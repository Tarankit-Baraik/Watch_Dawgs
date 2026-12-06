// Browser-side API client. Requests go to this Next.js origin and are proxied to FastAPI (next.config.mjs).

export const ACTOR_KEY = "watch-dawgs-actor";
export const ACTOR_EVENT = "watch-dawgs-actor-change";

export function getActor(): string {
  try {
    return localStorage.getItem(ACTOR_KEY) ?? "";
  } catch {
    return "";
  }
}

export function setActor(name: string) {
  try {
    localStorage.setItem(ACTOR_KEY, name);
  } catch {
    /* private mode: header falls back to empty */
  }
  window.dispatchEvent(new Event(ACTOR_EVENT));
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

// One plain-language line per API error code. The code itself stays visible next to it.
export const FRIENDLY_ERRORS: Record<string, string> = {
  actor_required: "Choose a profile in the sidebar before making changes.",
  unknown_actor: "The selected profile no longer exists. Choose another profile in the sidebar.",
  role_required: "Only an approver can take this step. Switch to an approver profile.",
  self_approval: "The person who created a ticket cannot approve it. A second person must approve.",
  illegal_transition: "This ticket cannot move to that stage from its current stage.",
  reason_required: "Add a short reason for this decision.",
  expiry_required: "Choose the date until which this risk is accepted.",
  invalid_expiry: "The acceptance date must be in the future and no more than 365 days away.",
  not_verified: "The latest scan still shows this vulnerability. Upload a new SBOM after the fix, then verify.",
  multiple_assets: "A ticket or an upload can cover only one application.",
  finding_resolved: "Some selected findings were already resolved by a newer scan.",
  already_ticketed: "Some selected findings already belong to an open ticket.",
  finding_not_found: "This finding does not exist. The link may be out of date.",
  ticket_not_found: "This ticket does not exist. The link may be out of date.",
  asset_not_found: "This application does not exist. The link may be out of date.",
  no_scan: "This application has no scans yet. Upload an SBOM first.",
  corpus_not_built: "The advisory library is not built yet, so evidence is unavailable. An administrator must build it.",
  unsupported_media_type: "Upload a CycloneDX JSON (.json) or CSV (.csv) file.",
  too_large: "The file is larger than 20 MB. Split it by application.",
  invalid_inventory: "The file could not be read as an SBOM. Check its format against the guide on this page.",
  invalid_request: "Some values are missing or out of range. Check the form and try again.",
  feed_unavailable: "Vulnerability data feeds are not downloaded yet. An administrator must run the data import.",
  internal_error: "The server hit an unexpected problem. Try again; if it repeats, check the API logs.",
  service_unavailable: "The analysis service did not respond. Check that the API is running.",
  network: "Cannot reach Watch_Dawgs. Check your connection and that the service is running.",
  http_error: "The request failed. Try again in a moment.",
};

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const actor = getActor();
  if (actor) headers.set("X-Actor", actor);
  if (typeof init.body === "string" && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  let res: Response;
  try {
    res = await fetch(path, { ...init, headers, cache: "no-store" });
  } catch (e) {
    throw new ApiError(0, "network", (e as Error).message);
  }
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    const e = body?.error;
    if (!e && res.status >= 500) throw new ApiError(res.status, "service_unavailable", `HTTP ${res.status} from the proxy`);
    throw new ApiError(res.status, e?.code ?? "http_error", e?.message ?? `HTTP ${res.status}`);
  }
  return body as T;
}

export type Band = "P0" | "P1" | "P2" | "P3";
export const BANDS: Band[] = ["P0", "P1", "P2", "P3"];
export const BAND_INFO: Record<Band, { label: string; range: string; sla: number }> = {
  P0: { label: "Critical", range: "80–100", sla: 7 },
  P1: { label: "High", range: "60–79", sla: 30 },
  P2: { label: "Medium", range: "40–59", sla: 90 },
  P3: { label: "Low", range: "0–39", sla: 180 },
};

export type User = { username: string; role: "analyst" | "approver" | "admin" };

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
  status: "clean" | "residual" | "no_known_fix" | string;
  major_jump: boolean | null;
  risk_removed: number;
  remaining_at_target: string[];
  finding_ids: number[];
};

export type PlanList = { scan_id: number; created_at: string; plans: Plan[] };

export type TicketEvent = { from_state: string | null; to_state: string; actor: string; at: string; reason: string | null };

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
  events?: TicketEvent[];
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

export type ScanResult = {
  scan_id: number;
  asset_id: number;
  asset: string;
  new: number;
  still_open: number;
  reopened: number;
  resolved: number;
  stats: { findings: number; by_band: Record<string, number> };
  skipped_components: Record<string, number>;
};

/** "2026-11-29T10:20:30Z" -> "2026-11-29 10:20" (UTC, as stored). */
export const when = (iso: string) => iso.slice(0, 16).replace("T", " ");
export const words = (state: string) => state.charAt(0) + state.slice(1).toLowerCase().replace(/_/g, " ");
