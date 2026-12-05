"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { ErrorBox, useLoad } from "@/components/ui";
import type { AuditEntry } from "@/lib/api";

export default function AuditPage() {
  return (
    <Suspense fallback={<p>Loading…</p>}>
      <Audit />
    </Suspense>
  );
}

// The append-only audit trail: every scan, ticket change and investigation, newest first.
function Audit() {
  const params = useSearchParams();
  const [entity, setEntity] = useState(params.get("entity") ?? "");
  const [entityId, setEntityId] = useState(params.get("entity_id") ?? "");
  const [limit, setLimit] = useState("100");
  const q = new URLSearchParams({ limit });
  if (entity) q.set("entity", entity);
  if (entityId) q.set("entity_id", entityId);
  const log = useLoad<AuditEntry[]>(`/api/v1/audit?${q}`);
  const href = (a: AuditEntry) => (a.entity === "ticket" ? "/tickets" : a.entity === "finding" ? `/findings/${a.entity_id}` : null);

  return (
    <>
      <h1>Audit log</h1>
      <p>
        <label>Entity{" "}
          <select value={entity} onChange={(e) => setEntity(e.target.value)}>
            <option value="">all</option><option>scan</option><option>ticket</option><option>finding</option>
          </select>
        </label>{" "}
        <label>Entity id <input type="number" min={1} value={entityId} onChange={(e) => setEntityId(e.target.value)} /></label>{" "}
        <label>Limit{" "}
          <select value={limit} onChange={(e) => setLimit(e.target.value)}>
            <option>50</option><option>100</option><option>500</option>
          </select>
        </label>
      </p>
      <ErrorBox error={log.error} />
      {log.data?.length === 0 && <p>No entries.</p>}
      {log.data && log.data.length > 0 && (
        <table>
          <thead><tr><th>#</th><th>At (UTC)</th><th>Actor</th><th>Action</th><th>Entity</th><th>Detail</th></tr></thead>
          <tbody>
            {log.data.map((a) => {
              const link = href(a);
              return (
                <tr key={a.id}>
                  <td>{a.id}</td>
                  <td>{a.at.slice(0, 19).replace("T", " ")}</td>
                  <td>{a.actor}</td>
                  <td>{a.action}</td>
                  <td>{link ? <Link href={link}>{a.entity} {a.entity_id}</Link> : `${a.entity} ${a.entity_id}`}</td>
                  <td><details><summary>show</summary><pre>{JSON.stringify(a.detail, null, 2)}</pre></details></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </>
  );
}
