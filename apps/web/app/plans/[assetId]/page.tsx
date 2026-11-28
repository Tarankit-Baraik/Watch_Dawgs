"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { ErrorBox, useLoad } from "@/components/ui";
import { api, type Plan, type Ticket } from "@/lib/api";

export default function PlanPage() {
  const { assetId } = useParams<{ assetId: string }>();
  const plans = useLoad<{ scan_id: number; created_at: string; plans: Plan[] }>(`/api/v1/plans/${assetId}`);
  const [msg, setMsg] = useState<Record<string, string>>({});

  async function ticket(p: Plan) {
    try {
      const t = await api<Ticket>("/api/v1/tickets", {
        method: "POST",
        body: JSON.stringify({ finding_ids: p.finding_ids, title: `Upgrade ${p.package} to ${p.target}` }),
      });
      setMsg((m) => ({ ...m, [p.package]: `Ticket ${t.id} created (due ${t.due_at.slice(0, 10)})` }));
    } catch (e) {
      setMsg((m) => ({ ...m, [p.package]: (e as Error).message }));
    }
  }

  return (
    <>
      <p><Link href="/">← Overview</Link></p>
      <h1>Upgrade plan</h1>
      <ErrorBox error={plans.error} />
      {plans.data && (
        <>
          <p className="muted">
            From scan {plans.data.scan_id} ({plans.data.created_at.slice(0, 16).replace("T", " ")}). One upgrade per package, re-verified against
            every advisory for that package, ranked by total risk removed.
          </p>
          <div className="table-wrap panel">
            <table>
              <thead><tr><th>Package</th><th>Current → target</th><th>Status</th><th>Open findings cleared</th><th>Risk removed</th><th></th></tr></thead>
              <tbody>
                {plans.data.plans.map((p) => (
                  <tr key={p.package}>
                    <td className="mono">{p.package}</td>
                    <td className="mono">{p.current} → {p.target ?? "no known fix"}{p.major_jump && <span className="tag"> major</span>}</td>
                    <td>{p.status}{p.remaining_at_target.length > 0 && <span className="muted"> (still: {p.remaining_at_target.join(", ")})</span>}</td>
                    <td>{p.finding_ids.length}</td>
                    <td>{p.risk_removed.toFixed(1)}</td>
                    <td>
                      <button className="secondary" disabled={!p.target || p.finding_ids.length === 0 || !!msg[p.package]?.startsWith("Ticket")} onClick={() => ticket(p)}>
                        Create ticket
                      </button>
                      {msg[p.package] && <div className="muted" role="status">{msg[p.package]}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </>
  );
}
