"use client";

import Link from "next/link";
import { useState } from "react";
import { BandBadge, ErrorBox, Icon, Loading, PageIntro, useActor, useLoad } from "@/components/ui";
import { api, when, words, type Asset, type Ticket, type User } from "@/lib/api";

const MAIN = ["OPEN", "TRIAGED", "PROPOSED", "APPROVED", "IN_PROGRESS", "FIXED", "VERIFIED"];
const SIDE = ["ACCEPTED_RISK", "FALSE_POSITIVE", "NOT_APPLICABLE"];
const CLOSED = new Set(["VERIFIED", "FALSE_POSITIVE", "NOT_APPLICABLE"]);
const day = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10);
const APPROVER_STATES = new Set(["APPROVED", "ACCEPTED_RISK"]);
const REASON_STATES = new Set(["ACCEPTED_RISK", "FALSE_POSITIVE", "NOT_APPLICABLE"]);
const STATE_HELP: Record<string, string> = {
  OPEN: "Raised, not yet reviewed.",
  TRIAGED: "Reviewed and confirmed as real work.",
  PROPOSED: "A fix is proposed and waits for approval.",
  APPROVED: "An approver signed off on the fix.",
  IN_PROGRESS: "Engineers are applying the fix.",
  FIXED: "Fix deployed; waits for a re-scan.",
  VERIFIED: "A new scan no longer shows the finding.",
  ACCEPTED_RISK: "Risk knowingly accepted until an expiry date.",
  FALSE_POSITIVE: "The match was wrong.",
  NOT_APPLICABLE: "The finding does not apply to this application.",
};

export default function TicketsPage() {
  const actor = useActor();
  const users = useLoad<User[]>("/api/v1/users");
  const assets = useLoad<Asset[]>("/api/v1/assets");
  const tickets = useLoad<Ticket[]>("/api/v1/tickets");
  const [state, setState] = useState("");
  const [assetId, setAssetId] = useState("");
  const [overdue, setOverdue] = useState(false);
  const me = users.data?.find((u) => u.username === actor) ?? null;
  const names = new Map(assets.data?.map((a) => [a.id, a.name]));

  const all = tickets.data ?? [];
  const count = (s: string) => all.filter((t) => t.state === s).length;
  const shown = all.filter((t) => (!state || t.state === state) && (!assetId || String(t.asset_id) === assetId) && (!overdue || t.overdue));
  const open = all.filter((t) => !CLOSED.has(t.state));

  return (
    <>
      <PageIntro
        title="Tickets"
        lede="Every fix moves through the same reviewed path, from triage to a verified re-scan. Approvals always need a second person."
        aim="Make sure each fix is reviewed, approved, done and proven, with a deadline set by its priority."
        audience="Analysts who move work forward; approvers who sign off; auditors who check the trail."
        does="Shows where every ticket stands and moves it on. Deadlines follow the band: P0 7 days, P1 30, P2 90, P3 180."
      />

      <div className="workflow" aria-label="Workflow stages; select one to filter">
        <ol className="states">
          {MAIN.map((s) => (
            <li key={s}>
              <button className="state" aria-pressed={state === s} onClick={() => setState(state === s ? "" : s)} title={STATE_HELP[s]}>
                <i aria-hidden="true" />
                <b>{tickets.data ? count(s) : "–"}</b>
                <span>
                  {words(s)}
                  {APPROVER_STATES.has(s) && <Icon name="lock" size={11} />}
                </span>
              </button>
            </li>
          ))}
        </ol>
        <div className="exits">
          <span className="kicker">Side exits · reason required</span>
          <div className="row" style={{ gap: 6 }}>
            {SIDE.map((s) => (
              <button key={s} className="chip" aria-pressed={state === s} onClick={() => setState(state === s ? "" : s)} title={STATE_HELP[s]}>
                <b>{tickets.data ? count(s) : "–"}</b> {words(s)}
                {APPROVER_STATES.has(s) && <Icon name="lock" size={11} />}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="toolbar">
        <label className="field" style={{ flex: "0 1 280px" }}>
          <span>Application</span>
          <select value={assetId} onChange={(e) => setAssetId(e.target.value)}>
            <option value="">All applications</option>
            {assets.data?.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>
        </label>
        <label className="check fit" style={{ height: 38 }}>
          <input type="checkbox" checked={overdue} onChange={(e) => setOverdue(e.target.checked)} /> Overdue only ({open.filter((t) => t.overdue).length})
        </label>
        {(state || assetId || overdue) && (
          <button
            type="button"
            className="btn ghost fit"
            onClick={() => {
              setState("");
              setAssetId("");
              setOverdue(false);
            }}
          >
            Reset
          </button>
        )}
        <span className="small fit" style={{ paddingBottom: 10 }}>
          <b>{tickets.data ? `${shown.length} of ${all.length}` : "–"}</b> <span className="muted">tickets · {open.length} open</span>
        </span>
        <span className="muted small fit" style={{ marginLeft: "auto", paddingBottom: 10 }}>
          {me ? (
            <>
              <b style={{ color: "var(--text)" }}>{me.username}</b> · {me.role === "analyst" ? "can move tickets, cannot approve" : "can approve tickets they did not raise"}
            </>
          ) : (
            "Choose a profile in the sidebar to move tickets"
          )}
        </span>
      </div>

      <div style={{ marginTop: 16 }}>
        <ErrorBox error={tickets.error} />
        {!tickets.data && !tickets.error && <Loading lines={4} />}
        {tickets.data && (
          <div className="panel flush">
            {shown.length === 0 ? (
              <p className="empty">No tickets match. Create one from a finding or an upgrade plan.</p>
            ) : (
              <ul className="ticket-list">
                {shown.map((t) => (
                  <TicketCard key={`${t.id}-${t.state}`} ticket={t} me={me} app={names.get(t.asset_id)} onChange={tickets.reload} />
                ))}
              </ul>
            )}
          </div>
        )}
      </div>
    </>
  );
}

function TicketCard({ ticket: t, me, app, onChange }: { ticket: Ticket; me: User | null; app?: string; onChange: () => void }) {
  const [to, setTo] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [history, setHistory] = useState<Ticket["events"] | null>(null);
  const [histError, setHistError] = useState<unknown>(null);
  const step = MAIN.indexOf(t.state);
  const forward = t.next_states.find((s) => MAIN.indexOf(s) > step && !SIDE.includes(s));

  // Mirror of the server's role rules, so blocked actions explain themselves before anyone clicks.
  function blocked(s: string): string | null {
    if (!me) return "Choose a profile first";
    if (APPROVER_STATES.has(s) && !["approver", "admin"].includes(me.role)) return "Needs the approver role";
    if (APPROVER_STATES.has(s) && me.username === t.author) return "Authors cannot approve their own ticket";
    return null;
  }

  async function apply(e: React.FormEvent) {
    e.preventDefault();
    if (!to) return;
    setError(null);
    setBusy(true);
    try {
      const body: Record<string, string> = { to };
      if (reason.trim()) body.reason = reason.trim();
      if (expires) body.expires_at = new Date(`${expires}T23:59:59Z`).toISOString();
      await api(`/api/v1/tickets/${t.id}/transition`, { method: "POST", body: JSON.stringify(body) });
      setTo(null);
      setReason("");
      onChange();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }
  async function toggleHistory() {
    if (history) return setHistory(null);
    try {
      setHistory((await api<Ticket>(`/api/v1/tickets/${t.id}`)).events ?? []);
      setHistError(null);
    } catch (e) {
      setHistError(e);
    }
  }

  return (
    <li className="ticket" aria-label={`Ticket ${t.id}`}>
      <div className="ticket-head">
        <div className="stack-sm" style={{ gap: 6, minWidth: 0 }}>
          <div className="row" style={{ gap: 12 }}>
            <BandBadge band={t.band} long />
            <span className="tag">{words(t.state)}</span>
            {t.overdue && <span className="tag danger">Overdue</span>}
            {t.expires_at && <span className="tag warn">Accepted until {t.expires_at.slice(0, 10)}</span>}
          </div>
          <h3>
            <span className="muted">#{t.id}</span> {t.title}
          </h3>
          <span className="small muted">
            {app ?? `Application ${t.asset_id}`} · raised by {t.author} on {t.created_at.slice(0, 10)} · due {t.due_at.slice(0, 10)} · findings{" "}
            {t.finding_ids.map((id, i) => (
              <span key={id}>
                {i > 0 && ", "}
                <Link href={`/findings/${id}`}>#{id}</Link>
              </span>
            ))}
          </span>
          {t.reason && <span className="small">Reason: {t.reason}</span>}
        </div>
        <div className="ticket-side">
          {step >= 0 && (
            <>
              <div className="track" aria-hidden="true">
                {MAIN.map((s, i) => (
                  <span key={s} className={i < step ? "on" : i === step ? "now" : ""} />
                ))}
              </div>
              <span className="small muted">
                Stage {step + 1} of {MAIN.length}
              </span>
            </>
          )}
          <button className="btn sm ghost" onClick={toggleHistory} aria-expanded={!!history}>
            {history ? "Hide history" : "History"}
          </button>
        </div>
      </div>

      {t.next_states.length > 0 && (
        <div className="stack-sm">
          <div className="actions">
            <span className="small muted">Move to:</span>
            {[...t.next_states]
              .sort((a, b) => Number(b === forward) - Number(a === forward))
              .map((s) => {
                const why = blocked(s);
                return (
                  <button
                    key={s}
                    type="button"
                    className={`btn sm${s === forward ? "" : " ghost"}`}
                    disabled={!!why}
                    aria-pressed={to === s}
                    onClick={() => setTo(to === s ? null : s)}
                    title={why ?? STATE_HELP[s]}
                    style={to === s ? { boxShadow: "0 0 0 3px var(--accent-soft)" } : undefined}
                  >
                    {APPROVER_STATES.has(s) && <Icon name="lock" size={12} />}
                    {words(s)}
                  </button>
                );
              })}
            {/* one reason line, not one per locked button */}
            {[...new Set(t.next_states.filter((s) => APPROVER_STATES.has(s)).map(blocked).filter(Boolean))].map((why) => (
              <span key={why} className="lock">
                {why}
              </span>
            ))}
          </div>
          {to && (
            <form className="confirm" onSubmit={apply}>
              <span className="small" style={{ flexBasis: "100%" }}>
                <b>{words(to)}:</b> {STATE_HELP[to]}
                {to === "VERIFIED" && " Upload a new SBOM of this application first if you have not."}
              </span>
              <label className="field" style={{ flex: "1 1 260px" }}>
                <span>Reason {REASON_STATES.has(to) ? "(required)" : "(optional)"}</span>
                <input value={reason} onChange={(e) => setReason(e.target.value)} required={REASON_STATES.has(to)} maxLength={1000} placeholder="Short note for the record" />
              </label>
              {to === "ACCEPTED_RISK" && (
                <label className="field">
                  <span>Accept until (max 365 days)</span>
                  <input type="date" value={expires} onChange={(e) => setExpires(e.target.value)} min={day(1)} max={day(364)} required />
                </label>
              )}
              <button className="btn" disabled={busy}>
                {busy ? "Saving…" : `Confirm: ${words(to)}`}
              </button>
              <button type="button" className="btn ghost" onClick={() => setTo(null)}>
                Cancel
              </button>
            </form>
          )}
          <ErrorBox error={error} />
        </div>
      )}

      <ErrorBox error={histError} />
      {history && (
        <div className="panel flush">
          <table>
            <thead>
              <tr>
                <th>When (UTC)</th>
                <th>By</th>
                <th>From</th>
                <th>To</th>
                <th>Reason</th>
              </tr>
            </thead>
            <tbody>
              {history.map((e, i) => (
                <tr key={i}>
                  <td className="nowrap">{when(e.at)}</td>
                  <td>{e.actor}</td>
                  <td>{e.from_state ? words(e.from_state) : <span className="muted">created</span>}</td>
                  <td>
                    <span className={`tag${e.to_state === "VERIFIED" ? " ok" : ""}`}>{words(e.to_state)}</span>
                  </td>
                  <td className="muted">{e.reason ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </li>
  );
}
