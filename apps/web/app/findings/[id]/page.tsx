"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { Fragment, useState } from "react";
import { BandBadge, ErrorBox, useLoad } from "@/components/ui";
import { api, type AuditEntry, type EvidenceChunk, type FindingDetail, type Investigation, type Ticket } from "@/lib/api";

export default function FindingPage() {
  const { id } = useParams<{ id: string }>();
  const finding = useLoad<FindingDetail>(`/api/v1/findings/${id}`);
  const evidence = useLoad<{ chunks: EvidenceChunk[]; missing_advisories: string[] }>(`/api/v1/findings/${id}/evidence`);
  const past = useLoad<AuditEntry[]>(`/api/v1/audit?entity=finding&entity_id=${id}&limit=20`);
  const f = finding.data;

  if (finding.error) return <ErrorBox error={finding.error} />;
  if (!f) return <p className="muted">Loading…</p>;
  const s = f.score;
  return (
    <>
      <p><Link href={`/findings?asset_id=${f.asset_id}`}>← Findings</Link></p>
      <h1><BandBadge band={f.band} /> {f.vuln_group} <span className="mono muted">in {f.package}@{f.version}</span></h1>
      <section>
        <dl className="kv">
          <dt>Status</dt><dd>{f.status}</dd>
          <dt>Identifiers</dt><dd className="mono">{f.ids.join(", ")}</dd>
          <dt>Match</dt><dd>{f.match_type} — {f.matches.map((m) => `${m.record_id} [${m.introduced ?? "?"}, ${m.fixed ?? m.last_affected ?? "no fix"}${m.fixed ? ")" : m.last_affected ? "]" : ")"}`).join("; ")}</dd>
          <dt>Fixed in</dt><dd className="mono">{f.fixed ?? "no known fixed version"}</dd>
          <dt>KEV</dt><dd>{f.kev ? `listed since ${f.kev.date_added}${f.kev.ransomware ? ", known ransomware use" : ""}` : "not listed"}</dd>
          <dt>Summary</dt><dd>{f.summary || "—"}</dd>
        </dl>
      </section>
      <section aria-labelledby="score-h">
        <h2 id="score-h">Score breakdown <span className="muted">(policy {s.scoring_version})</span></h2>
        <p>Risk <b>{s.risk}</b> → <BandBadge band={s.band} />{s.override && <span className="tag"> KEV override</span>}</p>
        <p className="mono">S {s.factors.S} · E {s.factors.E} · V = 0.35·S + 0.65·E = {s.factors.V} · C {s.factors.C} · Risk = 100·V·C</p>
        <dl className="kv">{Object.entries(s.inputs).map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd>{String(v)}</dd></Fragment>)}</dl>
        {s.assumptions.length > 0 && (<><h3>Assumptions</h3><ul>{s.assumptions.map((a) => <li key={a}>{a}</li>)}</ul></>)}
      </section>
      <Investigate findingId={f.id} onDone={past.reload} />
      <PastInvestigations entries={past.data} error={past.error} />
      <CreateTicket findingId={f.id} disabled={f.status !== "open"} />
      <section aria-labelledby="ev-h">
        <h2 id="ev-h">Evidence (matched advisories)</h2>
        <ErrorBox error={evidence.error} />
        {evidence.data?.missing_advisories.length ? <p className="muted">Not in the corpus: {evidence.data.missing_advisories.join(", ")}</p> : null}
        {evidence.data?.chunks.map((c) => (
          <div key={c.chunk_id}>
            <p className="muted"><a href={c.url} target="_blank" rel="noreferrer noopener">{c.advisory_id}</a> · {c.section}</p>
            <blockquote>{c.text}</blockquote>
          </div>
        ))}
      </section>
    </>
  );
}

function Investigate({ findingId, onDone }: { findingId: number; onDone: () => void }) {
  const [inv, setInv] = useState<Investigation | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function run(mode: "auto" | "template") {
    setBusy(true);
    setError(null);
    try {
      setInv(await api<Investigation>(`/api/v1/findings/${findingId}/investigate?mode=${mode}`, { method: "POST" }));
      onDone();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const r = inv?.report;
  return (
    <section aria-labelledby="inv-h">
      <h2 id="inv-h">Investigation</h2>
      <button onClick={() => run("auto")} disabled={busy}>{busy ? "Investigating…" : "Explain this finding"}</button>{" "}
      <button onClick={() => run("template")} disabled={busy}>Template only (no LLM)</button>
      <ErrorBox error={error} />
      {inv && r && (
        <div>
          <p>
            <span className={inv.mode === "llm" ? "tag tag-ok" : "tag"}>{inv.mode === "llm" ? `LLM (${inv.llm?.model}), verified` : "template"}</span>{" "}
            {inv.fallback_reason && <span className="muted">{inv.fallback_reason}</span>} <span className="tag">confidence {r.confidence}</span>
          </p>
          <p><b>Summary.</b> {r.summary}</p>
          <p><b>Impact.</b> {r.impact}</p>
          <p><b>Exploitation.</b> {r.exploitation_context}</p>
          <p><b>Recommended fix</b> (from the deterministic planner): <span className="mono">{r.recommended_fix}</span></p>
          <h3>Claims</h3>
          <ul>
            {r.claims.map((c, i) => (
              <li key={i}>{c.text} <span className="muted mono">[{c.evidence_ids.join(", ")}]</span></li>
            ))}
          </ul>
          {r.open_questions.length > 0 && (<><h3>Open questions</h3><ul>{r.open_questions.map((q) => <li key={q}>{q}</li>)}</ul></>)}
          <details>
            <summary>Sources cited</summary>
            <ul>
              {inv.facts.map((x) => <li key={x.id}><span className="mono">{x.id}</span> {x.text}</li>)}
              {inv.evidence.map((x) => <li key={x.id}><span className="mono">{x.id}</span> <a href={x.url} target="_blank" rel="noreferrer noopener">{x.advisory_id}</a> ({x.section})</li>)}
            </ul>
          </details>
        </div>
      )}
    </section>
  );
}

// Each investigation is written to the audit log; this lists the earlier ones for this finding.
function PastInvestigations({ entries, error }: { entries: AuditEntry[] | null; error: string | null }) {
  const runs = entries?.filter((a) => a.action === "investigation.created") ?? [];
  return (
    <section aria-labelledby="past-h">
      <h2 id="past-h">Earlier investigations</h2>
      <ErrorBox error={error} />
      {entries && runs.length === 0 && <p>None yet.</p>}
      {runs.map((a) => {
        const d = a.detail as { mode?: string; llm?: { model?: string } | null; fallback_reason?: string | null; report?: unknown };
        return (
          <details key={a.id}>
            <summary>
              {a.at.slice(0, 19).replace("T", " ")} · {a.actor} · {d.mode}
              {d.llm?.model ? ` (${d.llm.model})` : ""}
              {d.fallback_reason ? ` · ${d.fallback_reason}` : ""}
            </summary>
            <pre>{JSON.stringify(d.report, null, 2)}</pre>
          </details>
        );
      })}
    </section>
  );
}

function CreateTicket({ findingId, disabled }: { findingId: number; disabled: boolean }) {
  const [ticket, setTicket] = useState<Ticket | null>(null);
  const [title, setTitle] = useState("");
  const [error, setError] = useState<string | null>(null);
  async function create() {
    setError(null);
    try {
      const body = { finding_ids: [findingId], ...(title.trim() ? { title: title.trim() } : {}) };
      setTicket(await api<Ticket>("/api/v1/tickets", { method: "POST", body: JSON.stringify(body) }));
    } catch (e) {
      setError((e as Error).message);
    }
  }
  return (
    <section aria-labelledby="t-h">
      <h2 id="t-h">Remediation</h2>
      <label>Title (optional) <input value={title} maxLength={300} onChange={(e) => setTitle(e.target.value)} placeholder="default: Upgrade <package>" /></label>{" "}
      <button onClick={create} disabled={disabled || !!ticket}>Create ticket for this finding</button>{" "}
      <span className="muted">or group it by upgrade on the asset&apos;s upgrade plan.</span>
      <ErrorBox error={error} />
      {ticket && <p role="status">Created <Link href="/tickets">ticket {ticket.id}</Link> ({ticket.state}, due {ticket.due_at.slice(0, 10)}).</p>}
    </section>
  );
}
