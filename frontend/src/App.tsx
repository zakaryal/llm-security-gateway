import { useEffect, useState } from "react";
import {
  clearToken, decodeRoles, getToken, handleKeycloakCallback,
  loginWithKeycloak, setToken,
} from "./auth";
import {
  AuditEvent, ChatResult, Policy, fetchAudit, fetchPolicies,
  sendChat, updatePolicy,
} from "./api";

type View = "chat" | "audit" | "policies";

interface Message {
  role: "user" | "assistant" | "system";
  text: string;
  decision?: string;
}

export default function App() {
  const [token, setTokenState] = useState<string | null>(getToken());
  const [view, setView] = useState<View>("chat");
  const roles = token ? decodeRoles(token) : [];
  const canAudit = roles.includes("analyst") || roles.includes("admin");
  const canPolicies = canAudit;

  useEffect(() => {
    handleKeycloakCallback().then((ok) => {
      if (ok) setTokenState(getToken());
    });
  }, []);

  if (!token) {
    return <Login onToken={(t) => { setToken(t); setTokenState(t); }} />;
  }

  return (
    <div className="layout">
      <header>
        <h1>LLM Security Gateway</h1>
        <nav>
          <button className={view === "chat" ? "active" : ""} onClick={() => setView("chat")}>Chat</button>
          {canAudit && (
            <button className={view === "audit" ? "active" : ""} onClick={() => setView("audit")}>Security events</button>
          )}
          {canPolicies && (
            <button className={view === "policies" ? "active" : ""} onClick={() => setView("policies")}>Policies</button>
          )}
        </nav>
        <span className="roles">{roles.join(", ") || "no roles"}</span>
        <button onClick={() => { clearToken(); setTokenState(null); }}>Disconnect</button>
      </header>
      <main>
        {view === "chat" && <Chat />}
        {view === "audit" && canAudit && <Audit />}
        {view === "policies" && canPolicies && <Policies isAdmin={roles.includes("admin")} />}
      </main>
    </div>
  );
}

function Login({ onToken }: { onToken: (token: string) => void }) {
  const [pasted, setPasted] = useState("");
  return (
    <div className="login">
      <h1>LLM Security Gateway</h1>
      <p>Sign in with Keycloak (demo users are documented in the README),
         or paste a local dev token minted with scripts/mint_dev_token.py.</p>
      <button className="primary" onClick={loginWithKeycloak}>Login with Keycloak</button>
      <textarea value={pasted} onChange={(e) => setPasted(e.target.value)}
                placeholder="Paste dev token (local development only)" rows={4} />
      <button disabled={!pasted.trim()} onClick={() => onToken(pasted)}>Use pasted token</button>
      <p className="hint">Token is kept in sessionStorage only and cleared on disconnect.
         The backend verifies it and enforces roles on every request.</p>
    </div>
  );
}

function Chat() {
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);

  async function send() {
    const text = input.trim();
    if (!text || busy) return;
    setInput("");
    setBusy(true);
    setMessages((m) => [...m, { role: "user", text }]);
    try {
      const { status, body }: { status: number; body: ChatResult } = await sendChat(text);
      const label = body.decision ?? (status === 401 ? "unauthorized" : "error");
      const reply = body.reply ?? body.detail ?? `Request failed (${status})`;
      const meta = body.reasons?.length ? ` [${body.reasons.join(", ")}]` : "";
      setMessages((m) => [...m, { role: "assistant", text: reply + meta, decision: label }]);
    } catch {
      setMessages((m) => [...m, { role: "system", text: "Gateway unreachable. Is it running on :8000?" }]);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="chat">
      <div className="messages">
        {messages.length === 0 && (
          <p className="hint">Try a normal question, a message containing an email address,
             or a prompt-injection attempt — watch the decision badge.</p>
        )}
        {messages.map((message, i) => (
          <div key={i} className={`message ${message.role}`}>
            {message.decision && <span className={`badge ${message.decision}`}>{message.decision}</span>}
            <p>{message.text}</p>
          </div>
        ))}
      </div>
      <div className="composer">
        <input value={input} onChange={(e) => setInput(e.target.value)}
               onKeyDown={(e) => e.key === "Enter" && send()}
               placeholder="Message the model through the security gateway…" />
        <button className="primary" disabled={busy} onClick={send}>Send</button>
      </div>
    </section>
  );
}

function Audit() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [error, setError] = useState("");
  useEffect(() => {
    fetchAudit().then(setEvents).catch((e) => setError(String(e)));
  }, []);
  if (error) return <p className="error">{error}</p>;
  return (
    <section>
      <h2>Security events (redacted previews only)</h2>
      <table>
        <thead><tr>
          <th>Time</th><th>User</th><th>Decision</th><th>Category</th>
          <th>Score</th><th>DLP in/out</th><th>Preview</th>
        </tr></thead>
        <tbody>
          {events.map((event) => (
            <tr key={event.id}>
              <td>{new Date(event.timestamp).toLocaleTimeString()}</td>
              <td>{event.username}</td>
              <td><span className={`badge ${event.decision}`}>{event.decision}</span></td>
              <td>{event.category}</td>
              <td>{event.detection_score}</td>
              <td>{event.dlp_input_types.join(",") || "-"} / {event.dlp_output_types.join(",") || "-"}</td>
              <td className="preview">{event.redacted_preview}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {events.length === 0 && <p className="hint">No events yet — send a chat message first.</p>}
    </section>
  );
}

function Policies({ isAdmin }: { isAdmin: boolean }) {
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  useEffect(() => {
    fetchPolicies().then(setPolicies).catch((e) => setError(String(e)));
  }, []);

  async function save(policy: Policy) {
    try {
      const saved = await updatePolicy(policy.name, {
        block_threshold: policy.block_threshold,
        review_threshold: policy.review_threshold,
        redact_pii: policy.redact_pii,
        block_on_secret: policy.block_on_secret,
        enabled: policy.enabled,
      });
      setPolicies((all) => all.map((p) => (p.name === saved.name ? saved : p)));
      setNotice(`Policy ${saved.name} saved.`);
    } catch (e) {
      setError(String(e));
    }
  }

  if (error) return <p className="error">{error}</p>;
  return (
    <section>
      <h2>Policies {isAdmin ? "" : "(read-only for analysts)"}</h2>
      {notice && <p className="notice">{notice}</p>}
      {policies.map((policy, index) => (
        <div key={policy.name} className="policy">
          <h3>{policy.name}</h3>
          <p>{policy.description}</p>
          <label>Block threshold
            <input type="number" min={1} max={100} disabled={!isAdmin}
                   value={policy.block_threshold}
                   onChange={(e) => setPolicies((all) => all.map((p, i) =>
                     i === index ? { ...p, block_threshold: Number(e.target.value) } : p))} />
          </label>
          <label>Review threshold
            <input type="number" min={0} max={100} disabled={!isAdmin}
                   value={policy.review_threshold}
                   onChange={(e) => setPolicies((all) => all.map((p, i) =>
                     i === index ? { ...p, review_threshold: Number(e.target.value) } : p))} />
          </label>
          <label><input type="checkbox" disabled={!isAdmin} checked={policy.redact_pii}
                        onChange={(e) => setPolicies((all) => all.map((p, i) =>
                          i === index ? { ...p, redact_pii: e.target.checked } : p))} />
            Redact PII</label>
          <label><input type="checkbox" disabled={!isAdmin} checked={policy.block_on_secret}
                        onChange={(e) => setPolicies((all) => all.map((p, i) =>
                          i === index ? { ...p, block_on_secret: e.target.checked } : p))} />
            Block secrets</label>
          {isAdmin && <button className="primary" onClick={() => save(policy)}>Save</button>}
        </div>
      ))}
    </section>
  );
}
