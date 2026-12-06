"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { ErrorBox, Loading, PageIntro, Section, useLoad } from "@/components/ui";
import { when, words, type AuditEntry, type User } from "@/lib/api";

const ACTIONS: Record<string, string> = {
  "scan.created": "SBOM scanned",
  "ticket.created": "Ticket created",
  "ticket.transition": "Ticket moved",
  "investigation.created": "Explanation generated",
};

export default function AuditPage() {
  return (
    <Suspense fallback={<Loading />}>
      <Audit />
    </Suspense>
  );
}

/** One line a person can read without opening the JSON. */
function summary(a: AuditEntry): string {
  const d = a.detail as Record<string, unknown>;
  switch (a.action) {
    case "ticket.transition":
      return `${words(String(d.from))} → ${words(String(d.to))}${d.reason ? ` · “${d.reason}”` : ""}`;
    case "ticket.created":
      return `${(d.finding_ids as number[] | undefined)?.length ?? 0} finding(s), band ${d.band}`;
    case "scan.created":
      return `${d.new ?? 0} new · ${d.still_open ?? 0} still open · ${d.resolved ?? 0} resolved`;
    case "investigation.created":
      return d.mode === "llm" ? `AI explanation (${(d.llm as { model?: string } | null)?.model ?? "model"})` : "Template explanation";
    default:
      return "";
  }
}

// The append-only audit trail: every scan, ticket change and explanation.
function Audit() {
  const params = useSearchParams();
  const users = useLoad<User[]>("/api/v1/users");
  const [entity, setEntity] = useState(params.get("entity") ?? "");
  const [entityId, setEntityId] = useState(params.get("entity_id") ?? "");
  const [actor, setActor] = useState("");
  const [action, setAction] = useState("");
  const [order, setOrder] = useState("desc");
  const [limit, setLimit] = useState("100");
  const [open, setOpen] = useState<number | null>(null);
  const q = new URLSearchParams({ limit, order });
  if (entity) q.set("entity", entity);
  if (entityId) q.set("entity_id", entityId);
  if (actor) q.set("actor", actor);
  if (action) q.set("action", action);
  const log = useLoad<AuditEntry[]>(`/api/v1/audit?${q}`);
  const href = (a: AuditEntry) => (a.entity === "ticket" ? "/tickets" : a.entity === "finding" ? `/findings/${a.entity_id}` : null);
  const filtered = !!(entity || entityId || actor || action);

  return (
    <>
      <PageIntro
        title="Audit log"
        lede="A permanent, append-only record of every scan, ticket change and explanation. Entries cannot be edited or deleted."
        aim="Prove who did what, when, and why, for reviews, incidents and compliance checks."
        audience="Auditors, security leads, and anyone tracing a decision back to its source."
        does="Lists recorded events. Filter by person, action or record, sort by time, and expand any entry to see its full stored detail."
        flow={[
          { label: "Action in the app", sub: "scan, ticket, explanation" },
          { label: "Database write", sub: "same transaction" },
          { label: "Audit entry", sub: "append-only", on: true },
        ]}
      />

      <div className="toolbar">
          <label className="field">
            <span>Action</span>
            <select value={action} onChange={(e) => setAction(e.target.value)}>
              <option value="">All actions</option>
              {Object.entries(ACTIONS).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>Performed by</span>
            <select value={actor} onChange={(e) => setActor(e.target.value)}>
              <option value="">Anyone</option>
              {users.data?.map((u) => (
                <option key={u.username} value={u.username}>
                  {u.username} ({u.role})
                </option>
              ))}
              <option value="system">system (automatic)</option>
            </select>
          </label>
          <label className="field">
            <span>Record type</span>
            <select value={entity} onChange={(e) => setEntity(e.target.value)}>
              <option value="">All records</option>
              <option value="scan">Scans</option>
              <option value="ticket">Tickets</option>
              <option value="finding">Findings</option>
            </select>
          </label>
          <label className="field">
            <span>Record ID</span>
            <input type="number" min={1} value={entityId} onChange={(e) => setEntityId(e.target.value)} placeholder="Any" />
          </label>
          <div className="field fit">
            <span>Time order</span>
            <div className="seg" role="group" aria-label="Time order">
              <button type="button" aria-pressed={order === "desc"} onClick={() => setOrder("desc")}>
                Newest first
              </button>
              <button type="button" aria-pressed={order === "asc"} onClick={() => setOrder("asc")}>
                Oldest first
              </button>
            </div>
          </div>
          <label className="field">
            <span>Show</span>
            <select value={limit} onChange={(e) => setLimit(e.target.value)}>
              <option value="50">50 entries</option>
              <option value="100">100 entries</option>
              <option value="500">500 entries</option>
            </select>
          </label>
          {filtered && (
            <button
              type="button"
              className="btn ghost fit"
              onClick={() => {
                setEntity("");
                setEntityId("");
                setActor("");
                setAction("");
              }}
            >
              Reset
            </button>
          )}
      </div>

        <Section
          title={log.data ? `${log.data.length} entr${log.data.length === 1 ? "y" : "ies"}${filtered ? " match" : ""}` : "Entries"}
          desc="Times are UTC. Select Show to read the exact detail stored with an entry."
        >
          <ErrorBox error={log.error} />
          {!log.data && !log.error && <Loading lines={5} />}
          {log.data?.length === 0 && <p className="empty">No entries match these filters.</p>}
          {log.data && log.data.length > 0 && (
            <div className="panel flush">
              <table>
                <thead>
                  <tr>
                    <th className="num">#</th>
                    <th>When (UTC)</th>
                    <th>Performed by</th>
                    <th>Action</th>
                    <th>Record</th>
                    <th>Summary</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {log.data.flatMap((a) => {
                    const link = href(a);
                    const rows = [
                      <tr key={a.id}>
                        <td className="num muted">{a.id}</td>
                        <td className="nowrap">{when(a.at)}</td>
                        <td>{a.actor}</td>
                        <td>
                          <span title={a.action}>{ACTIONS[a.action] ?? a.action}</span>
                          <br />
                          <span className="mono small muted">{a.action}</span>
                        </td>
                        <td className="nowrap">
                          {link ? (
                            <Link href={link}>
                              {a.entity} #{a.entity_id}
                            </Link>
                          ) : (
                            `${a.entity} #${a.entity_id}`
                          )}
                        </td>
                        <td className="small">{summary(a)}</td>
                        <td>
                          <button className="btn sm ghost" onClick={() => setOpen(open === a.id ? null : a.id)} aria-expanded={open === a.id}>
                            {open === a.id ? "Hide" : "Show"}
                          </button>
                        </td>
                      </tr>,
                    ];
                    if (open === a.id)
                      rows.push(
                        <tr key={`${a.id}-detail`} className="expanded">
                          <td colSpan={7}>
                            <pre className="detail-pre">{JSON.stringify(a.detail, null, 2)}</pre>
                          </td>
                        </tr>,
                      );
                    return rows;
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Section>
    </>
  );
}
