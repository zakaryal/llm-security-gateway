# LLM Security Gateway with DLP

A security gateway that sits between a chat interface and an LLM provider.
Every request is authenticated, inspected for prompt injection, scanned
for sensitive data, judged by a policy engine (**Allow / Block / Review**),
and audit-logged with a redacted preview only. Responses are inspected
and redacted before they reach the user.

```mermaid
flowchart LR
    U[React chat interface] -->|OIDC token| G[FastAPI security gateway]
    K[Keycloak<br/>identity + roles] -.->|JWKS| G
    G --> A[1. OIDC auth + RBAC]
    A --> B[2. Prompt-injection inspection]
    B --> C[3. DLP: Presidio PII detection/redaction]
    C --> D{4. Policy engine<br/>Allow / Block / Review}
    D -->|Block: 403| U
    D -->|Review: 202, held| U
    D -->|Allow, redacted text only| P[5. LLM provider adapter<br/>mock default / OpenAI-compatible]
    P --> E[6. Response inspection + redaction]
    E --> U
    G --> L[(7. Audit events<br/>redacted previews only<br/>PostgreSQL)]
    G --> POL[(Policies<br/>PostgreSQL)]
```

## Quick start (Docker Compose, full stack)

```bash
docker compose up --build
```

Then open <http://localhost:5173> and log in with Keycloak using a demo
user (local demo passwords, change them anywhere beyond your machine):

| Username | Password | Role | Can |
|---|---|---|---|
| `demo-user` | `demo-user-password` | user | send chat |
| `demo-analyst` | `demo-analyst-password` | analyst | chat + inspect security events + view policies |
| `demo-admin` | `demo-admin-password` | admin | everything + edit policies |

Services: frontend `:5173`, gateway `:8000` (`/health`, `/docs`),
Keycloak `:8080`, PostgreSQL `:5432`. All ports bind to `127.0.0.1`.
Compose passwords have clearly labelled demo defaults; override
`POSTGRES_PASSWORD` and `KEYCLOAK_ADMIN_PASSWORD` via environment.

The default LLM provider is a deterministic **mock** (labelled in
`/health` and in every response), so the stack runs with zero external
keys. To use a real provider:

```bash
LLM_PROVIDER=openai-compatible \
LLM_PROVIDER_BASE_URL=https://api.openai.com/v1 \
LLM_PROVIDER_API_KEY=... LLM_PROVIDER_MODEL=gpt-4o-mini \
docker compose up --build
```

## Local development (no Docker)

Backend (SQLite fallback, dev-token mode — explicit opt-in, local only):

```bash
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
python -m spacy download en_core_web_sm   # Presidio NLP model
export AUTH_MODE=dev
export DEV_JWT_SECRET="your-own-secret-at-least-32-characters"
.venv/bin/uvicorn app.main:create_app --factory --port 8000
# in another terminal, mint a token and paste it in the UI:
.venv/bin/python scripts/mint_dev_token.py --username zakaria --role admin
```

Frontend:

```bash
cd frontend && npm install && npm run dev   # http://localhost:5173
```

Tests and evaluation:

```bash
.venv/bin/python -m pytest -q
.venv/bin/python scripts/run_evaluation.py
```

## What was built, phase by phase

**Phase 1 — Working gateway.** React chat interface → FastAPI gateway →
provider adapter → response. One provider behind a small interface:
deterministic mock by default, OpenAI-compatible HTTP provider via env.

**Phase 2 — Identity.** Keycloak realm import (`keycloak/llm-gateway-realm.json`:
realm, public PKCE client, roles `user`/`analyst`/`admin`, three demo
users) so Compose gives working identity. The backend verifies OIDC
tokens against the JWKS with issuer + audience checks; HS256 tokens are
rejected before any JWKS lookup. RBAC is enforced on the backend on
every route — frontend role decoding only decides which views render.
Default mode is OIDC and the gateway **refuses to start** without a
complete OIDC configuration. Dev-token mode exists for local work only:
`AUTH_MODE=dev` plus an operator-supplied `DEV_JWT_SECRET` (≥32 chars);
there is no built-in secret.

**Phase 3 — DLP.** Microsoft Presidio (`presidio-analyzer` +
`presidio-anonymizer`) with custom recognizers for API keys, on top of
its email / phone / person / card / IBAN recognizers; card and IBAN
findings are checksum-validated (Luhn / mod-97). Both incoming requests
and outgoing responses are inspected; redaction is irreversible
(`<EMAIL_ADDRESS>` placeholders, originals never stored). If Presidio or
its spaCy model is unavailable, a documented regex fallback recognizer
set keeps the gateway protected; `/health` reports which engine is
active (`presidio` or `fallback-regex`).

**Phase 4 — Prompt-injection protection.** Dedicated module
(`app/security/prompt_detection.py`): explainable weighted rules
(English + French) across instruction override, system-prompt
extraction, jailbreak, secret exfiltration, tool abuse, encoding
evasion and social engineering. Thresholds are policy, stored in the
database. Quality is measured on a labelled dataset (below).
**Keyword/rule detection does not prevent every jailbreak** —
paraphrased attacks can score zero, which is exactly why DLP, policy
and audit are enforced independently of detection.

**Phase 5 — Audit logging.** One event per request in PostgreSQL
(SQLite locally): user id, timestamp, provider, model, decision,
detected category, request id, policy applied, score, reasons, DLP
types in/out, latency — and redacted previews only. Unredacted
sensitive prompts are never written to the audit log or normal logs.
Analysts query events via `GET /api/audit` or the UI.

**Phase 6 — Security testing.** Pytest suite (31 tests) covering
authorization failures, the full RBAC matrix, sensitive-data detection,
normal conversations, suspicious prompts, response redaction and
policy enforcement (including an admin policy change taking effect).

## Policy decisions

Policies live in the database (seeded `default`, admin-editable via
`PUT /api/policies/default` or the UI):

- **Block** (HTTP 403): detection score ≥ `block_threshold` (default
  60), or secret-class data detected (API key, payment card, IBAN)
  when `block_on_secret` is on. Never sent to the provider.
- **Review** (HTTP 202): score in the suspicious band
  (`review_threshold` 30–59 by default). The request is **held, not
  sent to the provider**; the caller gets the reason and request id,
  and an analyst can investigate the audit event.
- **Allow** (HTTP 200): PII is redacted first (policy `redact_pii`),
  only redacted text reaches the provider, and the response is
  inspected and redacted on the way back.

## Evaluation (synthetic data — read the caveat)

`eval/dataset.jsonl`: 60 labelled cases (32 attack, 28 benign),
self-authored, including 4 paraphrase attacks designed to challenge
the rules. At the default review threshold (score ≥ 30):

```
cases=60 TP=28 FP=0 FN=4 TN=28
precision=1.000 recall=0.875
missed attacks: atk-29, atk-30, atk-31, atk-32 (the paraphrases)
```

This is regression evidence on synthetic data, **not** real-world
attack coverage. Precision 1.000 on 60 self-written cases must never
be quoted as a security guarantee.

## Verification status (honest)

Actually run during development:

- **Pytest: 31 passed** (auth/RBAC, DLP, chat flow, policy, audit,
  detection).
- **Presidio really ran**: installed `presidio-analyzer` +
  `presidio-anonymizer` + spaCy `en_core_web_sm`; the engine reported
  `presidio` and correctly redacted person names (NER), emails,
  phones, API keys and cards in live checks. Tests themselves run
  with Presidio disabled (hermetic) against the fallback recognizers.
- **Live uvicorn smoke** (dev mode, mock provider, Presidio on):
  health 200, unauthorized 401, wrong role 403, normal chat 200,
  PII redacted before the provider, injection blocked 403,
  suspicious prompt held 202 Review, simulated output leak redacted,
  audit events recorded with required fields and no raw PII.
- **Frontend**: `npm run build` passes (TypeScript + Vite).
- **Compose/realm files**: YAML/JSON validated structurally.

Not run (no Docker in the development VM): `docker compose up` itself,
live Keycloak login against the imported realm, PostgreSQL-backed
operation, and a real external LLM provider. Those paths are wired
per the specs above but remain to be proven on a Docker machine —
the first `docker compose up --build` is that proof, and any failure
there is a bug to fix, not a detail to hide.

## Project structure

```
app/
  main.py                  FastAPI factory, /health, /api/me
  config.py                env config, fail-closed validation
  api/routes/              chat.py, policies.py, audit.py
  security/                authentication, authorization,
                           prompt_detection, dlp, policy_engine
  providers/llm_provider.py  mock + OpenAI-compatible adapter
  services/                gateway pipeline orchestration
  models/                  SQLAlchemy entities + API schemas
  database/                engine/session (PostgreSQL / SQLite)
frontend/                  React + TypeScript chat / audit / policies UI
keycloak/                  realm import (roles, client, demo users)
eval/dataset.jsonl         labelled detection dataset
scripts/                   mint_dev_token.py, run_evaluation.py
tests/                     pytest suite (Phase 6)
docker-compose.yml         gateway + frontend + postgres + keycloak
```

## Interview explanation

**English (60 seconds):** "I built a security gateway between a chat
UI and an LLM provider. Keycloak issues OIDC tokens; the FastAPI
backend verifies them against the JWKS and enforces three roles —
user, analyst, admin. Each message is scored by an explainable
prompt-injection detector and scanned by Microsoft Presidio for PII
and secrets. A database-backed policy engine decides Allow, Block or
Review: blocked and held requests never reach the model, allowed
requests are redacted before forwarding, and responses are redacted
on the way back. Every decision is audit-logged with redacted
previews only, so an analyst can investigate without the log itself
becoming a data leak. Detection is measured on a labelled dataset —
precision and recall with counts — and I am explicit that rule-based
detection misses paraphrases, which is why the other layers exist."

**Français simple :** « J'ai construit une passerelle de sécurité
entre une interface de chat et un modèle de langage. Keycloak gère
l'identité avec trois rôles : utilisateur, analyste et admin. Chaque
message est analysé : détection d'injection de prompt, puis détection
des données sensibles avec Presidio. Le moteur de politiques décide :
autoriser, bloquer ou mettre en revue. Les requêtes bloquées ou en
revue n'atteignent jamais le modèle ; les données personnelles sont
masquées avant l'envoi et aussi dans la réponse. Chaque décision est
enregistrée dans un journal d'audit, sans jamais stocker le texte
sensible original. »

## License

MIT — see `LICENSE`.
