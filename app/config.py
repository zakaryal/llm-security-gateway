import os
KEYCLOAK_ISSUER = os.getenv("KEYCLOAK_ISSUER", "http://localhost:8080/realms/llm-gateway")
KEYCLOAK_JWKS_URL = os.getenv("KEYCLOAK_JWKS_URL", KEYCLOAK_ISSUER + "/protocol/openid-connect/certs")
ALLOWED_ISSUERS = [x.strip() for x in os.getenv("ALLOWED_ISSUERS", KEYCLOAK_ISSUER).split(",") if x.strip()]
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
LLM_API_KEY = os.getenv("LLM_API_KEY", "")
LLM_MODEL = os.getenv("LLM_MODEL", "gpt-4o-mini")
MOCK_LLM = os.getenv("MOCK_LLM", "true").lower() == "true"
DEV_MODE = os.getenv("DEV_MODE", "false").lower() == "true"
DATABASE_PATH = os.getenv("DATABASE_PATH", "audit.db")
MAX_PROMPT_CHARS = int(os.getenv("MAX_PROMPT_CHARS", "4000"))
# Company pilot policy (env only, no code change to tune):
SERVICE_API_KEY = os.getenv("SERVICE_API_KEY", "")  # empty = service-key auth disabled
BLOCK_THRESHOLD = int(os.getenv("BLOCK_THRESHOLD", "70"))
FLAG_THRESHOLD = int(os.getenv("FLAG_THRESHOLD", "40"))
RATE_LIMIT_PER_MIN = int(os.getenv("RATE_LIMIT_PER_MIN", "30"))
AUDIT_RETENTION_DAYS = int(os.getenv("AUDIT_RETENTION_DAYS", "90"))
