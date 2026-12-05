// Browser-side API client. Requests go to this Next.js origin and are proxied to FastAPI (next.config.mjs).

export const ACTOR_KEY = "watch-dawgs-actor";

export function getActor(): string {
  try {
    return localStorage.getItem(ACTOR_KEY) ?? "";
  } catch {
    return "";
  }
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const actor = getActor();
  if (actor) headers.set("X-Actor", actor);
  if (typeof init.body === "string" && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const res = await fetch(path, { ...init, headers, cache: "no-store" });
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    const e = body?.error ?? {};
    throw new ApiError(res.status, e.code ?? "http_error", e.message ?? `HTTP ${res.status}`);
  }
  return body as T;
}

export type Band = "P0" | "P1" | "P2" | "P3";

export type Asset = {
  id: number;
  name: string;
  owner_team: string | null;
  criticality: number | null;
  exposure: string | null;
  open_by_band: Partial<Record<Band, number>>;
};

export type FindingBrief = {
  id: number;
  asset_id: number;
  ecosystem: string;
  package: string;
  version: string;
  vuln_group: string;
  band: Band;
  risk: number;
  fixed: string | null;
  kev: { date_added: string; ransomware: boolean } | null;
  status: "open" | "resolved";
};

export type Score = {
  scoring_version: string;
  risk: number;
  band: Band;
  override: boolean;
  factors: Record<"S" | "E" | "V" | "C", number>;
  inputs: Record<string, string | number | boolean | null>;
  assumptions: string[];
};

export type FindingDetail = FindingBrief & {
  cves: string[];
  ids: string[];
  summary: string;
  match_type: string;
  matches: { record_id: string; match_type: string; introduced: string | null; fixed: string | null; last_affected: string | null }[];
  score: Score;
};

export type Plan = {
  package: string;
  ecosystem: string;
  current: string;
  target: string | null;
  status: string;
  major_jump: boolean | null;
  risk_removed: number;
  remaining_at_target: string[];
  finding_ids: number[];
};

export type Ticket = {
  id: number;
  asset_id: number;
  title: string;
  state: string;
  band: Band;
  author: string;
  created_at: string;
  due_at: string;
  overdue: boolean;
  expires_at: string | null;
  reason: string | null;
  finding_ids: number[];
  next_states: string[];
  events?: { from_state: string | null; to_state: string; actor: string; at: string; reason: string | null }[];
};

export type EvidenceChunk = { chunk_id: number; advisory_id: string; section: string; text: string; url: string };

export type Investigation = {
  mode: "llm" | "template";
  fallback_reason: string | null;
  llm: { model: string; prompt_version: string } | null;
  report: {
    summary: string;
    impact: string;
    exploitation_context: string;
    claims: { text: string; evidence_ids: string[] }[];
    confidence: string;
    open_questions: string[];
    recommended_fix: string;
  };
  facts: { id: string; text: string }[];
  evidence: { id: string; advisory_id: string; section: string; url: string }[];
};

export type AuditEntry = {
  id: number;
  at: string;
  actor: string;
  action: string;
  entity: string;
  entity_id: number;
  detail: Record<string, unknown>;
};

export type IngestRun = {
  fetched_at: string;
  source: string;
  status: string;
  sha256?: string;
  bytes?: number;
  records?: number;
  path?: string;
};
