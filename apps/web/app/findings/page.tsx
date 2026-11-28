"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { BandBadge, ErrorBox, useLoad } from "@/components/ui";
import type { Asset, FindingBrief } from "@/lib/api";

const PAGE = 50;

export default function FindingsPage() {
  return (
    <Suspense fallback={<p className="muted">Loading…</p>}>
      <Findings />
    </Suspense>
  );
}

function Findings() {
  const initialAsset = useSearchParams().get("asset_id") ?? "";
  const [assetId, setAssetId] = useState(initialAsset);
  const [priority, setPriority] = useState("");
  const [status, setStatus] = useState("open");
  const [offset, setOffset] = useState(0);
  const assets = useLoad<Asset[]>("/api/v1/assets");
  const q = new URLSearchParams({ status, limit: String(PAGE), offset: String(offset) });
  if (assetId) q.set("asset_id", assetId);
  if (priority) q.set("priority", priority);
  const page = useLoad<{ total: number; items: FindingBrief[] }>(`/api/v1/findings?${q}`);
  const reset = (fn: () => void) => { fn(); setOffset(0); };

  return (
    <>
      <h1>Findings</h1>
      <div className="row panel" role="search">
        <label>Asset
          <select value={assetId} onChange={(e) => reset(() => setAssetId(e.target.value))}>
            <option value="">all</option>
            {assets.data?.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
          </select>
        </label>
        <label>Priority
          <select value={priority} onChange={(e) => reset(() => setPriority(e.target.value))}>
            <option value="">all</option><option>P0</option><option>P1</option><option>P2</option><option>P3</option>
          </select>
        </label>
        <label>Status
          <select value={status} onChange={(e) => reset(() => setStatus(e.target.value))}>
            <option>open</option><option>resolved</option><option>all</option>
          </select>
        </label>
        <span className="muted">{page.data ? `${page.data.total} findings` : ""}</span>
      </div>
      <ErrorBox error={page.error} />
      {page.data?.total === 0 && <p className="muted">No findings match these filters.</p>}
      {page.data && page.data.items.length > 0 && (
        <div className="table-wrap panel">
          <table>
            <thead><tr><th>Band</th><th>Risk</th><th>Package</th><th>Vulnerability</th><th>KEV</th><th>Fixed in</th><th>Status</th></tr></thead>
            <tbody>
              {page.data.items.map((f) => (
                <tr key={f.id}>
                  <td><BandBadge band={f.band} /></td>
                  <td>{f.risk.toFixed(1)}</td>
                  <td className="mono">{f.package}@{f.version}</td>
                  <td><Link href={`/findings/${f.id}`}>{f.vuln_group}</Link></td>
                  <td>{f.kev ? `since ${f.kev.date_added}` : ""}</td>
                  <td className="mono">{f.fixed ?? "no known fix"}</td>
                  <td>{f.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="row" style={{ marginTop: 12 }}>
            <button className="secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
            <span className="muted">{offset + 1}–{Math.min(offset + PAGE, page.data.total)} of {page.data.total}</span>
            <button className="secondary" disabled={offset + PAGE >= page.data.total} onClick={() => setOffset(offset + PAGE)}>Next</button>
          </div>
        </div>
      )}
    </>
  );
}
