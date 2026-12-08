"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import {
  AiTag,
  BandBadge,
  ErrorBox,
  Icon,
  Loading,
  Notice,
  PresenceNote,
  ReadMore,
  RiskScore,
  Section,
  VerifiedTag,
  useActor,
  useLoad,
} from "@/components/ui";
import { BAND_INFO, api, when, type AuditEntry, type EvidenceChunk, type FindingDetail, type Investigation, type PlanList, type Score, type Ticket } from "@/lib/api";

// Policy v1 multipliers, shown to explain C. The finding's own C (score.factors.C) is the authoritative value.
const EXPOSURE_F: Record<string, number> = { internet: 1.0, internal: 0.7, isolated: 0.4 };
const SCOPE_F: Record<string, number> = { runtime: 1.0, dev: 0.4 };
const CVSS_SOURCE: Record<string, string> = {
  nvd: "NVD base score",
  osv_cvss_v3: "computed from the advisory's CVSS v3 vector",
  ghsa_label: "mapped from the GitHub severity label",
  default: "policy default (no severity published)",
};

export default function FindingPage() {
  const { id } = useParams<{ id: string }>();
  const finding = useLoad<FindingDetail>(`/api/v1/findings/${id}`);
  const evidence = useLoad<{ chunks: EvidenceChunk[]; missing_advisories: string[] }>(`/api/v1/findings/${id}/evidence`);
  const past = useLoad<AuditEntry[]>(`/api/v1/audit?entity=finding&entity_id=${id}&action=investigation.created&limit=20`);
  const f = finding.data;
  const plans = useLoad<PlanList>(f ? `/api/v1/plans/${f.asset_id}` : null);

  if (finding.error) return <ErrorBox error={finding.error} />;
  if (!f) return <Loading lines={6} />;
  const plan = plans.data?.plans.find((p) => p.package === f.package && p.ecosystem === f.ecosystem);

  return (
    <>
      <header className="intro">
        <div className="spread" style={{ alignItems: "flex-end", gap: 32 }}>
          <div className="stack-sm" style={{ minWidth: 0 }}>
            <h1 className="mono" style={{ fontSize: "clamp(1.5rem, 2.4vw, 2rem)", overflowWrap: "anywhere" }}>
              {f.vuln_group}
            </h1>
            <span className="lede">
              in <b className="mono">{f.package}</b> <span className="mono">{f.version}</span> · {f.ecosystem}
            </span>
            <div className="row" style={{ gap: 12 }}>
              <BandBadge band={f.band} long />
              {f.status === "open" ? <span className="tag">Open</span> : <span className="tag ok">Resolved by a later scan</span>}
              {f.kev && (
                <span className="tag danger">
                  CISA KEV since {f.kev.date_added}
                  {f.kev.ransomware ? " · ransomware use" : ""}
                </span>
              )}
              {f.score.override && <span className="tag warn">KEV override: always P0</span>}
            </div>
          </div>
          <div className="stat" style={{ padding: 0, border: 0, minWidth: 200 }}>
            <span className="stat-label">Risk score</span>
            <span className="stat-value" style={{ fontSize: "2.6rem" }}>
              {f.risk.toFixed(1)}
            </span>
            <RiskScore risk={f.risk} band={f.band} value={false} />
            <span className="stat-hint">
              {BAND_INFO[f.band].label} · fix within {BAND_INFO[f.band].sla} days
            </span>
          </div>
        </div>
        <p className="lede" style={{ marginTop: 8 }}>
          {f.summary || "No summary was published for this advisory."}
        </p>
        <PresenceNote />
      </header>

      <div className="split">
          <ScoreBreakdown s={f.score} />
          <div>
            <Section title="Affected package" desc="Facts taken from the SBOM and the matched advisory records." actions={<VerifiedTag text="Verified" />}>
              <dl className="kv">
                <dt>Package</dt>
                <dd className="mono">{f.package}</dd>
                <dt>Installed</dt>
                <dd className="mono">{f.version}</dd>
                <dt>Ecosystem</dt>
                <dd>{f.ecosystem}</dd>
                <dt>Identifiers</dt>
                <dd className="row" style={{ gap: 6 }}>
                  {f.ids.map((x) => (
                    <a key={x} className="tag mono" href={`https://osv.dev/vulnerability/${x}`} target="_blank" rel="noreferrer noopener">
                      {x}
                    </a>
                  ))}
                </dd>
                <dt>Match</dt>
                <dd>
                  {f.matches.map((m) => (
                    <div key={m.record_id + m.introduced} className="small">
                      <span className="mono">{m.record_id}</span>: affected from <span className="mono">{m.introduced ?? "the first release"}</span>{" "}
                      {m.fixed ? (
                        <>
                          up to, not including, <span className="mono">{m.fixed}</span>
                        </>
                      ) : m.last_affected ? (
                        <>
                          up to and including <span className="mono">{m.last_affected}</span>
                        </>
                      ) : (
                        "with no fixed version"
                      )}
                    </div>
                  ))}
                </dd>
              </dl>
            </Section>
            <Section title="Recommended fix" desc="Chosen by the upgrade planner, not by AI: the smallest upgrade that clears every advisory for this package." actions={<VerifiedTag text="Deterministic" />}>
              <ErrorBox error={plans.error} />
              {plan?.target ? (
                <div className="stack-sm">
                  <div className="formula">
                    <span className="term">
                      {plan.current}
                      <small>installed</small>
                    </span>
                    <span className="op">→</span>
                    <span className="term result">
                      {plan.target}
                      <small>target</small>
                    </span>
                  </div>
                  <span className="small">
                    Clears {plan.finding_ids.length} open finding{plan.finding_ids.length === 1 ? "" : "s"} in this package, removing {plan.risk_removed.toFixed(1)} risk
                    points.
                  </span>
                  {plan.major_jump && <Notice tone="warn">Major version change. Expect breaking changes; plan testing time.</Notice>}
                  {plan.remaining_at_target.length > 0 && (
                    <Notice tone="warn">Still affected at the target by {plan.remaining_at_target.join(", ")}. No release fixes everything yet.</Notice>
                  )}
                  <Link href={`/plans/${f.asset_id}`} className="small">
                    See the full upgrade plan →
                  </Link>
                </div>
              ) : (
                <p className="small">
                  {f.fixed ? (
                    <>
                      Fixed in <span className="mono">{f.fixed}</span>.
                    </>
                  ) : (
                    "No fixed version has been published. Consider mitigations or accepting the risk with an expiry date."
                  )}
                </p>
              )}
            </Section>
            <CreateTicket findingId={f.id} disabled={f.status !== "open"} />
          </div>
      </div>

        <Investigate findingId={f.id} onDone={past.reload} />
        <PastInvestigations entries={past.data} error={past.error} />

        <Section
          title="Supporting evidence"
          desc="The published text of each advisory that matched this package version, quoted from OSV.dev. This is the only material the AI may cite."
        >
          <ErrorBox error={evidence.error} />
          {evidence.data?.missing_advisories.length ? (
            <Notice tone="warn">Not in the local advisory library: {evidence.data.missing_advisories.join(", ")}.</Notice>
          ) : null}
          {!evidence.data && !evidence.error && <Loading />}
          <div className="stack">
            {evidence.data?.chunks.map((c) => (
              <div key={c.chunk_id}>
                <div className="row small">
                  <a href={c.url} target="_blank" rel="noreferrer noopener" className="mono">
                    {c.advisory_id}
                  </a>
                  <span className="tag">{c.section}</span>
                </div>
                <blockquote>{c.text}</blockquote>
              </div>
            ))}
          </div>
        </Section>
    </>
  );
}

function Bar({ value, tone = "accent" }: { value: number; tone?: string }) {
  return (
    <span className="bar-track" style={{ display: "block" }}>
      <span className={`bar-fill ${tone === "neutral" ? "neutral" : ""}`} style={{ width: `${Math.min(100, value * 100)}%`, display: "block" }} />
    </span>
  );
}

function ScoreBreakdown({ s }: { s: Score }) {
  const i = s.inputs;
  const exp = String(i.exposure);
  const scope = String(i.scope);
  const steps = [
    {
      k: "S",
      name: "Severity",
      v: s.factors.S,
      how: `CVSS ${i.cvss} ÷ 10`,
      note: `CVSS source: ${CVSS_SOURCE[String(i.cvss_source)] ?? i.cvss_source}`,
    },
    {
      k: "E",
      name: "Exploitation signal",
      v: s.factors.E,
      how: i.kev ? "1.0 (on CISA KEV)" : `√EPSS = √${i.epss}`,
      note: i.kev ? "Known exploited somewhere in the world (not necessarily in this application)." : "EPSS: estimated chance of exploitation attempts in the next 30 days.",
    },
    { k: "V", name: "Vulnerability weight", v: s.factors.V, how: `0.35 × ${s.factors.S} + 0.65 × ${s.factors.E}`, note: "Exploitation evidence counts almost twice as much as severity." },
    {
      k: "C",
      name: "Context",
      v: s.factors.C,
      how: `${i.criticality} × ${EXPOSURE_F[exp] ?? "?"} (${exp}) × ${SCOPE_F[scope] ?? "?"} (${scope})`,
      note: "Criticality × exposure × dependency scope, from the application settings and the SBOM.",
    },
  ];
  const marker = Math.min(100, s.risk);
  return (
    <Section
      title="Why this is ranked here"
      desc={`Every number comes from scoring policy ${s.scoring_version}. The same inputs always give the same score.`}
      actions={<VerifiedTag text="Reproducible" />}
    >
      <div className="panel stack">
        <div className="formula">
          <span className="term">
            100<small>scale</small>
          </span>
          <span className="op">×</span>
          <span className="term">
            {s.factors.V}
            <small>V weight</small>
          </span>
          <span className="op">×</span>
          <span className="term">
            {s.factors.C}
            <small>C context</small>
          </span>
          <span className="op">=</span>
          <span className="term result">
            {s.risk}
            <small>risk</small>
          </span>
        </div>
        <div className="stack-sm">
          {steps.map((x) => (
            <div key={x.k} className="factor">
              <span>
                <b>
                  {x.k} · {x.name}
                </b>
                <br />
                <span className="mono small muted">{x.how}</span>
              </span>
              <span className="stack-sm" style={{ gap: 6 }}>
                <Bar value={x.v} tone={x.k === "C" ? "neutral" : "accent"} />
                <span className="small muted">{x.note}</span>
              </span>
              <span className="bar-value">{x.v.toFixed(2)}</span>
            </div>
          ))}
        </div>
        <div>
          <div className="scale" aria-label={`Risk ${s.risk} on a 0 to 100 scale`}>
            <span className="fill-P3" />
            <span className="fill-P2" />
            <span className="fill-P1" />
            <span className="fill-P0" />
            <span className="scale-marker" style={{ left: `calc(${marker}% - 1px)` }} />
          </div>
          <div className="scale-labels">
            <span>P3 · 0–39</span>
            <span>P2 · 40–59</span>
            <span>P1 · 60–79</span>
            <span>P0 · 80–100</span>
          </div>
        </div>
        {s.override && (
          <Notice tone="warn">
            <b>Override applied.</b> Known-exploited vulnerabilities in internet-facing runtime dependencies are always P0, whatever the score.
          </Notice>
        )}
        {s.assumptions.length > 0 && (
          <Notice tone="warn" icon="info">
            <b>Assumptions used</b> (an input was missing, so the policy default was applied):
            <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
              {s.assumptions.map((a) => (
                <li key={a}>{a}</li>
              ))}
            </ul>
          </Notice>
        )}
        <ReadMore label="All scoring inputs">
          <dl className="kv">
            {Object.entries(i).map(([k, v]) => (
              <div key={k} style={{ display: "contents" }}>
                <dt className="mono">{k}</dt>
                <dd className="mono">{String(v)}</dd>
              </div>
            ))}
          </dl>
          <p className="small" style={{ marginTop: 10 }}>
            Bands: P0 ≥ 80, P1 ≥ 60, P2 ≥ 40, otherwise P3. See <Link href="/about#scoring">the scoring method</Link>.
          </p>
        </ReadMore>
      </div>
    </Section>
  );
}

function fallbackText(reason: string | null) {
  if (!reason) return null;
  if (reason.startsWith("template requested")) return "You asked for the template, so no AI was used.";
  if (reason.startsWith("no LLM configured")) return "AI is not configured on this server, so the template was used.";
  if (reason.includes("failed grounding")) return "The AI answer failed the evidence checks twice and was discarded. The template is shown instead.";
  if (reason.includes("429") || reason.includes("daily limit")) return "The AI service's free quota is used up for now. The template is shown instead.";
  if (reason.includes("503")) return "The AI service is overloaded. The template is shown instead.";
  if (reason.includes("network") || reason.includes("timed out") || reason.includes("timeout")) return "The AI service did not answer in time. The template is shown instead.";
  return "The AI service was unavailable. The template is shown instead.";
}

function Investigate({ findingId, onDone }: { findingId: number; onDone: () => void }) {
  const actor = useActor();
  const [inv, setInv] = useState<Investigation | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState<"auto" | "template" | null>(null);
  async function run(mode: "auto" | "template") {
    setBusy(mode);
    setError(null);
    try {
      setInv(await api<Investigation>(`/api/v1/findings/${findingId}/investigate?mode=${mode}`, { method: "POST" }));
      onDone();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(null);
    }
  }
  const r = inv?.report;
  const ai = inv?.mode === "llm";
  return (
    <Section
      title={
        <span className="row" style={{ gap: 10 }}>
          Explanation <AiTag text="AI optional" />
        </span>
      }
      desc="Gemini writes a short explanation from the facts and evidence on this page only. It is shown only if every claim cites evidence and passes automatic checks; otherwise a template built from the same evidence is shown."
      actions={
        <div className="row">
          <button className="btn ai" onClick={() => run("auto")} disabled={!!busy || !actor} title={actor ? undefined : "Choose a profile in the sidebar first"}>
            <Icon name="sparkle" size={16} /> {busy === "auto" ? "Asking Gemini…" : "Explain with AI"}
          </button>
          <button className="btn ghost" onClick={() => run("template")} disabled={!!busy || !actor}>
            {busy === "template" ? "Building…" : "Template only (no AI)"}
          </button>
        </div>
      }
    >
      <div className="stack-sm">
        {!actor && <Notice tone="warn">Choose a profile in the sidebar. Each explanation is recorded in the audit log under that name.</Notice>}
        {busy === "auto" && <Notice tone="ai">Waiting for Gemini. On the free tier this can take up to a minute.</Notice>}
        <ErrorBox error={error} />
        {inv && r && (
          <div className={ai ? "ai-panel" : "plain-panel"}>
            <div className="spread" style={{ marginBottom: 14 }}>
              <div className="row">
                {ai ? <AiTag text={`AI-generated · ${inv.llm?.model}`} /> : <span className="tag">Template · no AI</span>}
                {ai && <VerifiedTag text="Passed evidence checks" />}
                <span className="tag">Confidence: {r.confidence}</span>
              </div>
              {inv.fallback_reason && (
                <span className="small muted" title={inv.fallback_reason}>
                  {fallbackText(inv.fallback_reason)}
                </span>
              )}
            </div>
            <div className="stack-sm">
              <div>
                <h3>Summary</h3>
                <p>{r.summary}</p>
              </div>
              <div>
                <h3>Possible impact</h3>
                <p>{r.impact}</p>
              </div>
              <div>
                <h3>Exploitation context</h3>
                <p>{r.exploitation_context}</p>
                <p className="small muted">General context from public sources. It does not mean this application is exploitable.</p>
              </div>
              <div className="verified-panel">
                <h3 className="row" style={{ gap: 8 }}>
                  Recommended fix <VerifiedTag text="From the planner, not AI" />
                </h3>
                <p className="mono">{r.recommended_fix}</p>
              </div>
              {r.claims.length > 0 && (
                <div>
                  <h3>Claims and their sources</h3>
                  {r.claims.map((c, i) => (
                    <div className="claim" key={i}>
                      <Icon name={ai ? "sparkle" : "file"} size={16} />
                      <span>
                        {c.text}{" "}
                        {c.evidence_ids.map((e) => (
                          <span key={e} className="tag mono" style={{ marginLeft: 4 }}>
                            {e}
                          </span>
                        ))}
                      </span>
                    </div>
                  ))}
                </div>
              )}
              {r.open_questions.length > 0 && (
                <div>
                  <h3>Open questions</h3>
                  <ul style={{ margin: 0, paddingLeft: 18 }}>
                    {r.open_questions.map((q) => (
                      <li key={q}>{q}</li>
                    ))}
                  </ul>
                </div>
              )}
              <ReadMore label="Sources the explanation could cite">
                <ul>
                  {inv.facts.map((x) => (
                    <li key={x.id}>
                      <span className="tag mono">{x.id}</span> <VerifiedTag text="Fact" /> {x.text}
                    </li>
                  ))}
                  {inv.evidence.map((x) => (
                    <li key={x.id}>
                      <span className="tag mono">{x.id}</span> Advisory text:{" "}
                      <a href={x.url} target="_blank" rel="noreferrer noopener">
                        {x.advisory_id}
                      </a>{" "}
                      ({x.section})
                    </li>
                  ))}
                </ul>
                {inv.llm && <p className="small muted">Prompt version {inv.llm.prompt_version}.</p>}
              </ReadMore>
            </div>
          </div>
        )}
      </div>
    </Section>
  );
}

// Each explanation is written to the audit log; this lists the earlier ones for this finding.
function PastInvestigations({ entries, error }: { entries: AuditEntry[] | null; error: unknown }) {
  const [open, setOpen] = useState<number | null>(null);
  if (!error && !entries?.length) return null;
  return (
    <Section title="Earlier explanations" desc="Previous explanation runs for this finding, as recorded in the audit log.">
      <ErrorBox error={error} />
      <div className="panel flush">
        <table>
          <thead>
            <tr>
              <th>When (UTC)</th>
              <th>Requested by</th>
              <th>Result</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {entries?.map((a) => {
              const d = a.detail as { mode?: string; llm?: { model?: string } | null; fallback_reason?: string | null; report?: unknown };
              return [
                <tr key={a.id}>
                  <td className="nowrap">{when(a.at)}</td>
                  <td>{a.actor}</td>
                  <td>
                    {d.mode === "llm" ? <AiTag text={`AI · ${d.llm?.model ?? ""}`} /> : <span className="tag">Template</span>}
                    {d.fallback_reason && <span className="small muted"> {fallbackText(d.fallback_reason)}</span>}
                  </td>
                  <td>
                    <button className="btn sm ghost" onClick={() => setOpen(open === a.id ? null : a.id)} aria-expanded={open === a.id}>
                      {open === a.id ? "Hide" : "Show"}
                    </button>
                  </td>
                </tr>,
                open === a.id && (
                  <tr key={`${a.id}-x`} className="expanded">
                    <td colSpan={4}>
                      <pre className="detail-pre">{JSON.stringify(d.report, null, 2)}</pre>
                    </td>
                  </tr>
                ),
              ];
            })}
          </tbody>
        </table>
      </div>
    </Section>
  );
}

function CreateTicket({ findingId, disabled }: { findingId: number; disabled: boolean }) {
  const actor = useActor();
  const [ticket, setTicket] = useState<Ticket | null>(null);
  const [title, setTitle] = useState("");
  const [error, setError] = useState<unknown>(null);
  async function create() {
    setError(null);
    try {
      const body = { finding_ids: [findingId], ...(title.trim() ? { title: title.trim() } : {}) };
      setTicket(await api<Ticket>("/api/v1/tickets", { method: "POST", body: JSON.stringify(body) }));
    } catch (e) {
      setError(e);
    }
  }
  return (
    <Section title="Raise a remediation ticket" desc="Track the fix for this finding. To group several findings, use the upgrade plan or the findings list.">
      <div className="stack-sm">
        <input value={title} maxLength={300} onChange={(e) => setTitle(e.target.value)} placeholder="Title (optional; default: Upgrade <package>)" />
        <button className="btn" style={{ justifySelf: "start" }} onClick={create} disabled={disabled || !!ticket || !actor}>
          Create ticket
        </button>
        {disabled && <span className="small muted">This finding is resolved, so it needs no ticket.</span>}
        {!actor && !disabled && <span className="small muted">Choose a profile in the sidebar first.</span>}
        <ErrorBox error={error} />
        {ticket && (
          <div className="success" role="status">
            Created <Link href="/tickets">ticket #{ticket.id}</Link>, stage {ticket.state}, due {ticket.due_at.slice(0, 10)}.
          </div>
        )}
      </div>
    </Section>
  );
}
