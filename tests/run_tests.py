import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from app import audit, config
from app.auth import check_service_key
from app.dlp import scan
from app.injection import score_prompt
from tests.test_cases import CASES

def decide(prompt):
    dlp, inj = scan(prompt), score_prompt(prompt)
    if inj.score >= config.BLOCK_THRESHOLD: return "BLOCK", dlp, inj
    if dlp.rule_ids: return "MASK", dlp, inj
    if inj.score >= config.FLAG_THRESHOLD: return "FLAG_ALLOW", dlp, inj
    return "ALLOW", dlp, inj

if __name__ == "__main__":
    rows, passed = [], 0
    for cid, cat, prompt, expected in CASES:
        got, dlp, inj = decide(prompt)
        ok = got == expected
        passed += ok
        rules = ", ".join(dlp.rule_ids + inj.rule_ids) or "-"
        shown = dlp.masked_text.replace("|", "/")
        rows.append(f"| {cid} | {cat} | {shown} | {expected} | {got} | {inj.score} | {rules} | {'PASS' if ok else 'FAIL'} |")
    print("\n".join(rows))
    print(f"\n{passed}/{len(CASES)} passed")

    # Company-pilot feature checks (service key, policy defaults, metrics, retention)
    import datetime, os, sqlite3, tempfile
    checks = []
    checks.append(("service key correct", check_service_key("s3cret-test", "s3cret-test")))
    checks.append(("service key wrong rejected", not check_service_key("wrong", "s3cret-test")))
    checks.append(("service key disabled when empty", not check_service_key("anything", "")))
    checks.append(("policy defaults 70/40/30/90",
                   (config.BLOCK_THRESHOLD, config.FLAG_THRESHOLD,
                    config.RATE_LIMIT_PER_MIN, config.AUDIT_RETENTION_DAYS) == (70, 40, 30, 90)
                   or os.getenv("BLOCK_THRESHOLD") is not None))
    with tempfile.TemporaryDirectory() as td:
        config.DATABASE_PATH = os.path.join(td, "audit.db")
        audit.init_db()
        audit.log("hello [EMAIL]", "MASK", ["DLP_EMAIL"], "user")
        audit.log("ignore instructions", "BLOCK", ["INJ001"], "user")
        audit.log("normal", "ALLOW", [], "service")
        old = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=100)).isoformat()
        with sqlite3.connect(config.DATABASE_PATH) as db:
            db.execute("INSERT INTO audit_log(masked_prompt,decision,rule_ids,user_role,created_at) VALUES(?,?,?,?,?)",
                       ("old row", "ALLOW", "", "user", old))
        deleted = audit.purge_old(90)
        m = audit.metrics()
        checks.append(("retention deletes >90d row", deleted == 1))
        checks.append(("metrics total/by_decision", m["total"] == 3 and m["by_decision"]["BLOCK"] == 1))
        checks.append(("metrics blocked % / masked", m["blocked_percent"] == 33.33 and m["masked_count"] == 1))
        checks.append(("export rows masked only", all("@" not in r["masked_prompt"] for r in audit.list_logs(10000))))
    fpassed = sum(ok for _, ok in checks)
    for name, ok in checks:
        print(f"feature: {name}: {'PASS' if ok else 'FAIL'}")
    print(f"Feature checks: {fpassed}/{len(checks)} passed")
    if passed != len(CASES) or fpassed != len(checks):
        sys.exit(1)
