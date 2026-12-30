import csv, io, json, time
from collections import defaultdict, deque
from pathlib import Path
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field
from . import audit, config
from .auth import primary_role, require_role
from .dlp import scan as dlp_scan
from .injection import score_prompt
from .llm_client import chat as llm_chat

app = FastAPI(title="LLM Security Gateway")
STATIC = Path(__file__).parent / "static"
audit.init_db()

class ChatRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=config.MAX_PROMPT_CHARS)

# In-memory rate limit: RATE_LIMIT_PER_MIN per user. Resets on restart;
# a shared store (Redis) would be needed for multiple instances.
_hits: dict[str, deque] = defaultdict(deque)

def rate_limit(user) -> None:
    now, window = time.monotonic(), _hits[str(user.get("sub"))]
    while window and now - window[0] >= 60:
        window.popleft()
    if len(window) >= config.RATE_LIMIT_PER_MIN:
        raise HTTPException(429, f"Rate limit: {config.RATE_LIMIT_PER_MIN} requests per minute")
    window.append(now)

@app.get("/")
def chat_page(): return FileResponse(STATIC / "chat.html")

@app.get("/admin")
def admin_page(): return FileResponse(STATIC / "admin.html")

@app.get("/api/health")
def health(): return {"status": "ok", "mock_llm": config.MOCK_LLM}

@app.post("/api/chat")
async def chat(req: ChatRequest, user=Depends(require_role("user"))):
    rate_limit(user)
    role = primary_role(user)
    input_dlp = dlp_scan(req.prompt)                 # 1. input DLP
    injection = score_prompt(req.prompt)             # 2. injection check
    rule_ids = input_dlp.rule_ids + injection.rule_ids

    if injection.score >= config.BLOCK_THRESHOLD:                        # 3. block before any LLM call
        audit.log(input_dlp.masked_text, "BLOCK", rule_ids, role)
        return JSONResponse(status_code=403, content={
            "decision": "BLOCK", "injection_score": injection.score,
            "rule_ids": rule_ids, "masked_prompt": input_dlp.masked_text,
            "response": "Request blocked by prompt-injection policy."})

    if input_dlp.rule_ids and injection.score >= config.FLAG_THRESHOLD:
        decision = "MASK_FLAG"
    elif input_dlp.rule_ids:
        decision = "MASK"
    elif injection.score >= config.FLAG_THRESHOLD:
        decision = "FLAG_ALLOW"
    else:
        decision = "ALLOW"

    raw_response = await llm_chat(input_dlp.masked_text)   # 4. LLM gets masked prompt only
    output_dlp = dlp_scan(raw_response)                    # 5. output DLP
    all_rules = rule_ids + [r for r in output_dlp.rule_ids if r not in rule_ids]
    audit.log(input_dlp.masked_text, decision, all_rules, role)  # 6. masked audit only
    return {"decision": decision, "injection_score": injection.score,
            "rule_ids": all_rules, "masked_prompt": input_dlp.masked_text,
            "response": output_dlp.masked_text}

@app.get("/api/audit")
def get_audit(user=Depends(require_role("admin"))):  # admin only, enforced here
    return audit.list_logs()

@app.get("/api/metrics")
def get_metrics(user=Depends(require_role("admin"))):  # admin only
    return audit.metrics()

@app.get("/api/audit/export")
def export_audit(format: str = "csv", user=Depends(require_role("admin"))):  # admin only, for SOC
    rows = audit.list_logs(limit=10000)
    if format == "json":
        return Response(json.dumps(rows, indent=2), media_type="application/json",
                        headers={"Content-Disposition": "attachment; filename=audit-export.json"})
    if format != "csv":
        raise HTTPException(400, "format must be csv or json")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "masked_prompt", "decision", "rule_ids", "user_role", "created_at"])
    for r in rows:
        w.writerow([r["id"], r["masked_prompt"], r["decision"], ",".join(r["rule_ids"]), r["user_role"], r["created_at"]])
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=audit-export.csv"})
