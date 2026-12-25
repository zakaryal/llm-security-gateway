// Token handling. The token lives in sessionStorage only (cleared when
// the tab closes) — never localStorage. Role decoding here only gates
// which views render; the backend enforces RBAC on every request.
const TOKEN_KEY = "gateway_token";
const ID_TOKEN_KEY = "gateway_id_token";

const KEYCLOAK_URL = import.meta.env.VITE_KEYCLOAK_URL ?? "http://localhost:8080";
const REALM = import.meta.env.VITE_KEYCLOAK_REALM ?? "llm-gateway";
const CLIENT_ID = import.meta.env.VITE_KEYCLOAK_CLIENT_ID ?? "llm-gateway-frontend";

export function getToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string) {
  sessionStorage.setItem(TOKEN_KEY, token.trim());
}

export function clearToken() {
  sessionStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(ID_TOKEN_KEY);
}

// RP-initiated logout: clearing local tokens is not enough, because
// Keycloak's SSO session cookie would silently log the same account
// back in on the next login. Redirect to Keycloak's end-session
// endpoint (with the id_token as hint) so the SSO session itself is
// terminated and the next login asks for credentials again — which
// is what makes switching accounts (user/analyst/admin) possible.
export function logout() {
  const idToken = sessionStorage.getItem(ID_TOKEN_KEY);
  clearToken();
  if (!idToken) return; // dev-token mode: nothing to end server-side
  const params = new URLSearchParams({
    client_id: CLIENT_ID,
    post_logout_redirect_uri: window.location.origin + "/",
    id_token_hint: idToken,
  });
  window.location.href =
    `${KEYCLOAK_URL}/realms/${REALM}/protocol/openid-connect/logout?${params}`;
}

export function decodeRoles(token: string): string[] {
  try {
    const payload = JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
    const roles = new Set<string>([
      ...(payload.realm_access?.roles ?? []),
      ...(payload.resource_access?.[CLIENT_ID]?.roles ?? []),
      ...(payload.roles ?? []),
    ]);
    return [...roles].map((r) => r.toLowerCase())
      .filter((r) => ["user", "analyst", "admin"].includes(r));
  } catch {
    return [];
  }
}

function base64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// OIDC authorization-code flow with PKCE against Keycloak.
export async function loginWithKeycloak() {
  const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  sessionStorage.setItem("pkce_verifier", verifier);
  const params = new URLSearchParams({
    client_id: CLIENT_ID,
    response_type: "code",
    scope: "openid profile",
    redirect_uri: window.location.origin + "/",
    code_challenge: base64Url(new Uint8Array(digest)),
    code_challenge_method: "S256",
  });
  window.location.href =
    `${KEYCLOAK_URL}/realms/${REALM}/protocol/openid-connect/auth?${params}`;
}

export async function handleKeycloakCallback(): Promise<boolean> {
  const params = new URLSearchParams(window.location.search);
  const code = params.get("code");
  const verifier = sessionStorage.getItem("pkce_verifier");
  if (!code || !verifier) return false;
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: CLIENT_ID,
    code,
    redirect_uri: window.location.origin + "/",
    code_verifier: verifier,
  });
  const response = await fetch(
    `${KEYCLOAK_URL}/realms/${REALM}/protocol/openid-connect/token`,
    { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body });
  sessionStorage.removeItem("pkce_verifier");
  window.history.replaceState({}, "", "/");
  if (!response.ok) return false;
  const data = await response.json();
  if (data.access_token) {
    setToken(data.access_token);
    if (data.id_token) sessionStorage.setItem(ID_TOKEN_KEY, data.id_token);
    return true;
  }
  return false;
}
