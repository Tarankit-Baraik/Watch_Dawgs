"use client";

import Link from "next/link";
import { Fragment, useState } from "react";
import { BandBadge, ErrorBox, useLoad } from "@/components/ui";
import { api, type Asset, type Ticket } from "@/lib/api";

// Dispositions are offered but never preselected: the default is the forward step.
const SIDE_EXITS = new Set(["FALSE_POSITIVE", "NOT_APPLICABLE", "ACCEPTED_RISK"]);
const STATES = ["", "OPEN", "TRIAGED", "PROPOSED", "APPROVED", "IN_PROGRESS", "FIXED", "VERIFIED", "ACCEPTED_RISK", "FALSE_POSITIVE", "NOT_APPLICABLE"];

export default function TicketsPage() {
  const [state, setState] = useState("");
  const [overdue, setOverdue] = useState(false);
  const [assetId, setAssetId] = useState("");
  const assets = useLoad<Asset[]>("/api/v1/assets");
  const q = new URLSearchParams();
  if (state) q.set("state", state);
  if (assetId) q.set("asset_id", assetId);
  if (overdue) q.set("overdue", "true");
  const tickets = useLoad<Ticket[]>(`/api/v1/tickets?${q}`);
  return (
    <>
      <h1>Tickets</h1>
      <div className="row panel">
        <label>State<select value={state} onChange={(e) => setState(e.target.value)}>{STATES.map((s) => <option key={s} value={s}>{s || "all"}</option>)}</select></label>
        <label>Asset<select value={assetId} onChange={(e) => setAssetId(e.target.value)}><option value="">all</option>{assets.data?.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label>
        <label className="actor"><input type="checkbox" checked={overdue} onChange={(e) => setOverdue(e.target.checked)} /> overdue only</label>
        <span className="muted">VERIFIED needs a re-scan without the finding; approvals need a second person.</span>
      </div>
      <ErrorBox error={tickets.error} />
      {tickets.data?.length === 0 && <p className="muted">No tickets.</p>}
      {tickets.data?.map((t) => <TicketRow key={`${t.id}-${t.state}`} ticket={t} onChange={tickets.reload} />)}
    </>
  );
}

function TicketRow({ ticket: t, onChange }: { ticket: Ticket; onChange: () => void }) {
  const [to, setTo] = useState(t.next_states.find((s) => !SIDE_EXITS.has(s)) ?? t.next_states[0] ?? "");
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<Ticket["events"] | null>(null);

  async function move(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const body: Record<string, string> = { to };
      if (reason) body.reason = reason;
      if (expires) body.expires_at = new Date(`${expires}T23:59:59Z`).toISOString();
      await api(`/api/v1/tickets/${t.id}/transition`, { method: "POST", body: JSON.stringify(body) });
      setReason("");
      onChange();
    } catch (err) {
      setError((err as Error).message);
    }
  }
  async function toggleHistory() {
    setHistory(history ? null : ((await api<Ticket>(`/api/v1/tickets/${t.id}`)).events ?? []));
  }

  return (
    <section>
      <p>
        <BandBadge band={t.band} /> <b>#{t.id} {t.title}</b> <span className="tag">{t.state}</span>{" "}
        {t.overdue && <span className="tag" style={{ color: "var(--p0)" }}>overdue</span>}
        <span className="muted"> · by {t.author} · due {t.due_at.slice(0, 10)} · findings {t.finding_ids.map((id, i) => <Fragment key={id}>{i > 0 && ", "}<Link href={`/findings/${id}`}>{id}</Link></Fragment>)}</span>
        {t.expires_at && <span className="muted"> · accepted until {t.expires_at.slice(0, 10)}</span>}
      </p>
      {t.next_states.length > 0 ? (
        <form className="row" onSubmit={move}>
          <label>Move to<select value={to} onChange={(e) => setTo(e.target.value)}>{t.next_states.map((s) => <option key={s}>{s}</option>)}</select></label>
          <label>Reason<input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="required for dispositions" /></label>
          {to === "ACCEPTED_RISK" && <label>Accept until<input type="date" value={expires} onChange={(e) => setExpires(e.target.value)} required /></label>}
          <button>Apply</button>
          <button type="button" className="secondary" onClick={toggleHistory}>{history ? "Hide history" : "History"}</button>
        </form>
      ) : (
        <button type="button" className="secondary" onClick={toggleHistory}>{history ? "Hide history" : "History"}</button>
      )}
      <ErrorBox error={error} />
      {history && (
        <ol className="muted">
          {history.map((e, i) => <li key={i}>{e.at.slice(0, 19).replace("T", " ")} · {e.actor}: {e.from_state ?? "—"} → {e.to_state}{e.reason ? ` (${e.reason})` : ""}</li>)}
        </ol>
      )}
    </section>
  );
}
