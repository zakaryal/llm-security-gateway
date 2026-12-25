import { getToken } from "./auth";

const API_BASE = import.meta.env.VITE_API_BASE ?? "http://localhost:8000";

export interface ChatResult {
  request_id: string;
  decision: "allow" | "block" | "review";
  reply: string | null;
  category: string;
  detection_score: number;
  reasons: string[];
  policy_applied: string;
  dlp_input_types: string[];
  dlp_output_types: string[];
  provider: string;
  model: string;
  detail?: string;
}

export interface AuditEvent {
  id: string;
  request_id: string;
  timestamp: string;
  username: string;
  roles: string[];
  provider: string;
  decision: string;
  category: string;
  policy_applied: string;
  detection_score: number;
  reasons: string[];
  dlp_input_types: string[];
  dlp_output_types: string[];
  redacted_preview: string;
  latency_ms: number;
  status: string;
  event_type: string;
}

export interface Policy {
  name: string;
  description: string;
  block_threshold: number;
  review_threshold: number;
  redact_pii: boolean;
  block_on_secret: boolean;
}

async function request(path: string, init: RequestInit = {}): Promise<Response> {
  return fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${getToken() ?? ""}`,
      ...(init.headers ?? {}),
    },
  });
}

export async function sendChat(message: string): Promise<{ status: number; body: ChatResult }> {
  const response = await request("/api/chat", {
    method: "POST",
    body: JSON.stringify({ message }),
  });
  return { status: response.status, body: await response.json() };
}

export async function fetchAudit(): Promise<AuditEvent[]> {
  const response = await request("/api/audit?limit=100");
  if (!response.ok) throw new Error(`Audit request failed (${response.status})`);
  return response.json();
}

export async function fetchPolicies(): Promise<Policy[]> {
  const response = await request("/api/policies");
  if (!response.ok) throw new Error(`Policies request failed (${response.status})`);
  return response.json();
}

export async function updatePolicy(name: string, changes: Partial<Policy>): Promise<Policy> {
  const response = await request(`/api/policies/${name}`, {
    method: "PUT",
    body: JSON.stringify(changes),
  });
  if (!response.ok) throw new Error(`Policy update failed (${response.status})`);
  return response.json();
}
