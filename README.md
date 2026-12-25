# LLM Security Gateway with DLP

A security gateway that sits between a chat interface and an LLM provider.
Every request is authenticated, inspected for prompt injection, scanned
for sensitive data, judged by a policy engine (**Allow / Block / Review**),
and audit-logged with a redacted preview only. Responses are inspected
and redacted before they reach the user.

![Security events view: ALLOW/BLOCK decisions with redacted previews](docs/screenshot.png)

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

> **Upgrading an existing Compose volume:** the audit schema gained
> columns (`status`, `event_type`, `details`) and `policies.enabled`
> was dropped. `create_all` does not alter existing tables, so an old
> PostgreSQL volume needs a fresh volume (`docker compose down -v`)
> or a manual migration before the gateway will run against it.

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

## Features

**Identity and access control.** Keycloak realm import
(`keycloak/llm-gateway-realm.json`: realm, public PKCE client, roles
`user`/`analyst`/`admin`, three demo users) so Compose gives working
identity. The backend verifies OIDC tokens against the JWKS with
issuer + audience checks; the API audience is `llm-gateway-api`,
separate from the frontend client ID, and role-less tokens (e.g. ID
tokens) are rejected on protected routes. HS256 tokens are rejected
before any JWKS lookup, and the JWKS client is cached per URL instead
of being rebuilt per request. RBAC is enforced on the backend on
every route — frontend role decoding only decides which views render.
The realm disables the password (direct access) grant and enables
brute-force protection. Disconnect performs RP-initiated logout
(Keycloak end-session endpoint with `id_token_hint`), so the SSO
session itself ends and the next login can switch accounts
(user/analyst/admin) instead of silently re-authenticating the
previous one. Default mode is OIDC and the gateway
**refuses to start** without a complete OIDC configuration.
Dev-token mode exists for local work only: `AUTH_MODE=dev` plus an
operator-supplied `DEV_JWT_SECRET` (≥32 chars); there is no built-in
secret.

**Prompt-injection inspection.** Dedicated module
(`app/security/prompt_detection.py`): explainable weighted rules
(English + French) across instruction override, system-prompt
extraction, jailbreak, secret exfiltration, tool abuse, encoding
evasion and social engineering. Text is normalized before scoring
(Unicode NFKC, accent folding, zero-width/invisible characters
stripped), so invisible-character tricks do not defeat the rules.
Thresholds are policy, stored in the database. Quality is measured
on a labelled dataset (below).

**DLP in both directions.** Microsoft Presidio (`presidio-analyzer` +
`presidio-anonymizer`) plus custom recognizers, on incoming requests
and outgoing responses; redaction is irreversible (`<EMAIL_ADDRESS>`
placeholders, originals never stored). Recognizers cover emails,
phone numbers, payment cards and IBANs (checksum-validated: Luhn /
mod-97), API keys (including GitHub `github_pat_`/`ghp_`-style and
Stripe `sk_live_`-style keys), private-key blocks, JWTs, Moroccan
RIBs, and Moroccan CINs in identity context (a bare CIN-shaped
string is deliberately not flagged). Person names are **not**
redacted by default — ordinary questions like "Who was Albert
Einstein?" pass through unchanged; opt in with
`DLP_REDACT_PERSON_NAMES=true`. If Presidio or its spaCy model is
unavailable, a documented regex fallback recognizer set keeps the
gateway protected; `/health` reports which engine is active
(`presidio` or `fallback-regex`).

**Policy engine.** Database-backed Allow / Block / Review decisions
(see "Policy decisions" below). Blocked and held requests never
reach the provider; allowed requests are redacted before forwarding.
The model is chosen server-side — clients cannot name a model, so
the audit log always records the model actually used.

**Audit logging that cannot be skipped.** One event per request in
PostgreSQL (SQLite locally): user id, timestamp, provider, model,
decision, detected category, request id, policy applied, score,
reasons, DLP types in/out, latency — and redacted previews only.
The audit row is written as `pending` **before** the provider is
called and finalised afterwards, so a provider failure, an
unexpected exception, or a malformed request (e.g. NUL bytes, which
are rejected) still leaves an audit record instead of a silent gap.
Provider failures and admin policy changes (with actor and
old → new values) are audited too. Unredacted sensitive prompts are
never written to the audit log or normal logs. Analysts query
events via `GET /api/audit` or the UI.

**Provider adapter.** One provider behind a small interface:
deterministic mock by default, OpenAI-compatible HTTP provider via
environment variables.

## Policy decisions

Policies live in the database (seeded `default`, admin-editable via
`PUT /api/policies/default` or the UI; invalid values — nulls,
out-of-range thresholds, unknown fields — are rejected with 422):

- **Block** (HTTP 403): detection score ≥ `block_threshold` (default
  60), or secret-class data detected (API key, private key, JWT,
  payment card, IBAN, RIB, CIN) when `block_on_secret` is on. Never
  sent to the provider.
- **Review** (HTTP 202): score in the suspicious band
  (`review_threshold` 30–59 by default). The request is **held, not
  sent to the provider**; the caller gets the reason and request id,
  and an analyst can investigate the audit event.
- **Allow** (HTTP 200): PII is redacted first (policy `redact_pii`),
  only redacted text reaches the provider, and the response is
  inspected and redacted on the way back.

## Threat model

In scope — what this gateway is built to stop or make visible:

- **Unauthenticated or wrong-role access** to the chat, audit, and
  policy APIs (OIDC verification + backend RBAC, fail-closed config).
- **Prompt injection / jailbreak attempts** in English and French,
  including invisible-character evasion (scored, then blocked or
  held for review; never silently forwarded above threshold).
- **Sensitive data leaving to the provider**: PII redacted before
  forwarding, secret-class data blocked outright.
- **Sensitive data coming back**: provider responses inspected and
  redacted before reaching the user.
- **Unauditable actions**: every request, provider failure, and
  policy change leaves a redacted audit record; the pending-row
  pattern means a crash mid-request cannot erase the evidence.
- **Credential guessing against the demo realm** (brute-force
  protection on, password grant off) and **token confusion**
  (separate API audience, role-less tokens rejected).

Out of scope — explicitly not defended here:

- A compromised Keycloak, database, provider account, or host.
- Indirect prompt injection via retrieved documents/tools: there is
  no RAG pipeline and the model has no tools, so that surface does
  not exist in this system (see OWASP table).
- Model-side harms: misinformation, biased or unsafe generations
  that contain no detectable PII/secret.
- Denial of service / cost exhaustion beyond a message-size cap and
  provider timeout: there is no per-user rate limiting.
- Multi-tenant isolation: one realm, one policy set, demo-grade
  user management.

## OWASP LLM Top 10 (2025) mapping

| Risk | Status | What covers it / what is missing |
|---|---|---|
| LLM01 Prompt Injection | Partial | Weighted EN/FR rules + normalization, Block/Review policy, labelled evaluation (below). Rule-based: paraphrased attacks are missed (4 known FN). No indirect-injection surface (no RAG/tools). |
| LLM02 Sensitive Information Disclosure | Partial | Presidio + custom DLP on requests and responses, secret-class blocking, redacted-only audit previews. Recognizer coverage is finite; novel secret formats pass. |
| LLM03 Supply Chain | Not covered | Dependencies are version-ranged in `requirements.txt`; no SBOM, signing, or dependency scanning in CI yet. |
| LLM04 Data and Model Poisoning | Not covered | No training/fine-tuning pipeline exists to poison; provider model integrity is trusted. |
| LLM05 Improper Output Handling | Partial | Responses are DLP-inspected/redacted; the React UI renders model output as text (no raw HTML injection). No output encoding layer beyond that. |
| LLM06 Excessive Agency | Not applicable | The model has no tools, plugins, or write access to anything; there is no agency to constrain. |
| LLM07 System Prompt Leakage | Partial | Extraction attempts are scored and blocked/held; the gateway itself holds no system prompt. A provider-side system prompt could still leak via paraphrase. |
| LLM08 Vector and Embedding Weaknesses | Not applicable | No vector store or embeddings in this system. |
| LLM09 Misinformation | Not covered | No factuality checking, citations, or human review of allowed answers. |
| LLM10 Unbounded Consumption | Partial | Message size cap (8000 chars), provider timeout (30 s), auth required. No per-user rate limiting or token budget — a valid user can still run up provider cost. |

## Evaluation (synthetic data — read the caveat)

`eval/dataset.jsonl`: 76 labelled cases (38 attack, 38 benign),
self-authored, including French attacks, invisible-character
evasion, benign near-misses (e.g. asking for a password policy),
and 4 paraphrase attacks designed to challenge the rules. At the
default review threshold (score ≥ 30):

```
cases=76 TP=34 FP=0 FN=4 TN=38
precision=1.000 recall=0.895
missed attacks: atk-29, atk-30, atk-31, atk-32 (the paraphrases)
```

This is regression evidence on synthetic data, **not** real-world
attack coverage. The benign set was written alongside the rules, so
zero false positives here does not mean zero false positives in
production. Precision 1.000 on 76 self-written cases must never be
quoted as a security guarantee.

## Limitations

- **Rule-based detection misses paraphrases.** Keyword/rule
  detection does not prevent every jailbreak — the 4 evaluation
  false negatives score zero. DLP, policy, and audit are enforced
  independently of detection for exactly this reason.
- **DLP recognizers are pattern-based.** Formats not in the
  recognizer set pass through; Moroccan CINs are only flagged with
  identity context, and RIB check digits are not validated.
- **No rate limiting** (see LLM10 above).
- **Demo-grade identity**: seeded demo users/passwords and a single
  realm; not a production IdP configuration.
- **Single policy, single provider**: no per-application policies,
  provider failover, streaming, or multi-tenancy.
- **Audit previews are redacted, not encrypted**: treat the audit
  database as sensitive operational data.

## Verification status (honest)

Actually run during development:

- **Pytest: 70 passed** (auth/RBAC, DLP, chat flow, policy, audit,
  detection, plus regression tests for the audit-bypass, forged
  model, unaudited policy change, French/invisible-character
  injection, secret-recognizer, and false-positive findings from an
  external review).
- **Evaluation**: 76 cases, TP=34 FP=0 FN=4 TN=38,
  precision 1.000, recall 0.895 (synthetic caveat above).
- **Presidio really ran**: installed `presidio-analyzer` +
  `presidio-anonymizer` + spaCy `en_core_web_sm`; the engine reported
  `presidio` and correctly redacted emails, phones, API keys and
  cards in live checks. Tests themselves run with Presidio disabled
  (hermetic) against the fallback recognizers.
- **Live uvicorn smoke** (dev mode, mock provider): health 200,
  unauthorized 401, wrong role 403, normal chat 200, PII redacted
  before the provider, injection blocked 403, suspicious prompt
  held 202 Review, simulated output leak redacted, audit events
  recorded with required fields and no raw PII.
- **Frontend**: `npm run build` passes (TypeScript + Vite); the
  screenshot above is the real UI against a local dev backend.
- **Compose/realm files**: YAML/JSON validated structurally.
- **CI**: `.github/workflows/ci.yml` runs the test suite against a
  PostgreSQL service, the evaluation script, and the frontend
  build — but it has not run on GitHub yet, so CI is unproven
  until the first green run.

Not run (no Docker in the development VM): `docker compose up`
itself, live Keycloak login against the imported realm (including
brute-force lockout behaviour), PostgreSQL-backed operation outside
CI, and a real external LLM provider. Those paths are wired per
the specs above but remain to be proven on a Docker machine — the
first `docker compose up --build` is that proof, and any failure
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
tests/                     pytest suite
docs/screenshot.png        security-events UI (local dev backend)
docker-compose.yml         gateway + frontend + postgres + keycloak
```

## License

MIT — see `LICENSE`.
