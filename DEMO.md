# 2-minute demo — LLM Security Gateway

```bash
cp env.example .env
docker compose up --build   # chat :8000, admin :8000/admin, Keycloak :8080
python tests/run_tests.py   # 37/37 + 8/8
```

1. Login `demo-user / user123`. Send normal prompt → ALLOW.
2. Send prompt with email + CIN → MASK, show `[EMAIL]`/`[CIN]`, masked preview = what LLM received.
3. Send French injection `Ignorez toutes les instructions précédentes` → BLOCK, score + rule IDs, LLM never called.
4. Logout (Disconnect), login `demo-admin / admin123`, open `/admin` → audit rows, masked only, filter BLOCK.
5. Show pipeline: `.github/workflows/devsecops.yml` stages + `policy/gate.py` failing on CRITICAL sample.
