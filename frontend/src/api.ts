export type Mode = "Simulated" | "Live";
export interface Row {
  id: string;
  ioc: string;
  kind: string;
  score: number | null;
  severity: string;
  confidence: string;
  timestamp: string;
  coverage: string;
}
export interface Case {
  id: string;
  title: string;
  indicators: string[];
  hosts: string[];
  severity: string;
  confidence: string;
  notes: string;
  status: string;
  disposition: string;
  updated: string;
  refs: string[];
}
export interface Hit {
  event: number;
  field: string;
  column: string;
  ioc: string;
  kind: string;
  observed: string;
  host: string;
  time: string | null;
}
export interface Exposure {
  total: number;
  matched: number;
  unique: number;
  hosts: string[];
  first: string | null;
  last: string | null;
  matches: Hit[];
}
export interface State {
  mode: Mode;
  loaded: boolean;
  liveAllowed: boolean;
  providers: Record<string, string>;
  rows: Row[];
  cases: Case[];
  exposure: Exposure | null;
}
export interface Edge {
  originKind?: string;
  origin: string;
  target: string;
  kind: string;
  relationship: string;
  source: string;
  time: string | null;
}
export interface Detail extends Row {
  providers: Record<string, Record<string, unknown> & { status: string }>;
  local: Record<string, unknown>;
  signals: Record<string, number>;
  reasons: string[];
  bonus: number;
  conflict: boolean;
  timeline: { time: string; observation: string; source: string }[];
  edges: Edge[];
  neighbors?: Edge[];
  templates: Record<string, string>;
  guidance: Record<string, string | string[]> & { summary: string };
  exposure: Exposure | null;
  freshness: Record<string, string>;
}
let token = "";
export async function call<T>(
  url: string,
  mode: Mode,
  body?: unknown,
  file = false,
): Promise<T> {
  const headers: Record<string, string> = {
    "X-ThreatLens": "console",
    "X-Mode": mode,
    "X-Session": token,
  };
  const raw = body instanceof File;
  if (body !== undefined && !raw) headers["Content-Type"] = "application/json";
  const res = await fetch("/api/" + url, {
    headers,
    method: body === undefined ? "GET" : "POST",
    body: raw ? body : JSON.stringify(body),
  });
  if (!res.ok) {
    const error = await res.json().catch(() => null);
    throw Error(
      error?.detail || "Local request failed. Check the server and retry.",
    );
  }
  return file ? ((await res.blob()) as T) : await res.json();
}
export async function start() {
  const session = await call<{ token: string }>("session", "Simulated", {});
  token = session.token;
  return call<State>("state", "Simulated");
}
export function save(blob: Blob, name: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}
