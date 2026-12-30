import sqlite3, datetime
from . import config

def _cutoff(days):
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).isoformat()

def purge_old(days=None):
    """Delete audit rows older than retention. Returns rows deleted."""
    days = config.AUDIT_RETENTION_DAYS if days is None else days
    if days <= 0:
        return 0
    with sqlite3.connect(config.DATABASE_PATH) as db:
        cur = db.execute("DELETE FROM audit_log WHERE created_at < ?", (_cutoff(days),))
    return cur.rowcount

def init_db():
    with sqlite3.connect(config.DATABASE_PATH) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS audit_log(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            masked_prompt TEXT NOT NULL,
            decision TEXT NOT NULL,
            rule_ids TEXT NOT NULL,
            user_role TEXT NOT NULL,
            created_at TEXT NOT NULL)""")
    purge_old()

def log(masked_prompt, decision, rule_ids, user_role):
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with sqlite3.connect(config.DATABASE_PATH) as db:
        db.execute("INSERT INTO audit_log(masked_prompt,decision,rule_ids,user_role,created_at) VALUES(?,?,?,?,?)",
                   (masked_prompt, decision, ",".join(rule_ids), user_role, ts))
    purge_old()
    return ts

def list_logs(limit=100):
    with sqlite3.connect(config.DATABASE_PATH) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute("SELECT id,masked_prompt,decision,rule_ids,user_role,created_at FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) | {"rule_ids": r["rule_ids"].split(",") if r["rule_ids"] else []} for r in rows]

DECISIONS = ["ALLOW", "MASK", "FLAG_ALLOW", "MASK_FLAG", "BLOCK"]

def metrics():
    with sqlite3.connect(config.DATABASE_PATH) as db:
        rows = db.execute("SELECT decision, COUNT(*) FROM audit_log GROUP BY decision").fetchall()
    by = {d: 0 for d in DECISIONS}
    by.update(dict(rows))
    total = sum(by.values())
    masked = by["MASK"] + by["MASK_FLAG"]
    return {"total": total, "by_decision": by,
            "blocked_percent": round(100 * by["BLOCK"] / total, 2) if total else 0.0,
            "masked_count": masked}
