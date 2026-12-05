"use client";

import Link from "next/link";
import { useState } from "react";
import { BandBadge, ErrorBox, useLoad } from "@/components/ui";
import { api, type Asset, type IngestRun } from "@/lib/api";

type IngestRuns = { latest_age_hours: Record<string, number>; runs: IngestRun[] };
type ScanResult = { scan_id: number; asset: string; new: number; still_open: number; reopened: number; resolved: number;
  stats: { findings: number; by_band: Record<string, number> }; skipped_components: Record<string, number> };

const BANDS = ["P0", "P1", "P2", "P3"] as const;

export default function Overview() {
  const assets = useLoad<Asset[]>("/api/v1/assets");
  const feeds = useLoad<IngestRuns>("/api/v1/ingest-runs?limit=20");
  return (
    <>
      <h1>Overview</h1>
      <section aria-labelledby="assets-h">
        <h2 id="assets-h">Assets</h2>
        <ErrorBox error={assets.error} />
        {assets.data?.length === 0 && <p className="muted">No assets yet. Upload an SBOM below.</p>}
        {assets.data && assets.data.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Asset</th><th>Team</th><th>Exposure</th><th>Criticality</th>
                  {BANDS.map((b) => <th key={b}><BandBadge band={b} /></th>)}<th></th></tr>
              </thead>
              <tbody>
                {assets.data.map((a) => (
                  <tr key={a.id}>
                    <td>{a.name}</td><td>{a.owner_team ?? "—"}</td><td>{a.exposure ?? "not set"}</td>
                    <td>{a.criticality ?? "not set"}</td>
                    {BANDS.map((b) => <td key={b}>{a.open_by_band[b] ?? 0}</td>)}
                    <td><Link href={`/findings?asset_id=${a.id}`}>Findings</Link> · <Link href={`/plans/${a.id}`}>Upgrade plan</Link></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <Upload onDone={assets.reload} />
      <section aria-labelledby="feeds-h">
        <h2 id="feeds-h">Feed snapshots</h2>
        <ErrorBox error={feeds.error} />
        {feeds.data && (
          <p>
            {Object.entries(feeds.data.latest_age_hours).map(([s, h]) => (
              <span key={s} className="tag" style={{ marginRight: 8 }}>{s}: {h} h old</span>
            ))}
          </p>
        )}
        {feeds.data && feeds.data.runs.length > 0 && (
          <details>
            <summary>Last {feeds.data.runs.length} ingest runs</summary>
            <table>
              <thead><tr><th>Fetched (UTC)</th><th>Source</th><th>Status</th><th>Bytes</th><th>SHA-256</th></tr></thead>
              <tbody>
                {feeds.data.runs.map((r, i) => (
                  <tr key={i}><td>{r.fetched_at.slice(0, 19).replace("T", " ")}</td><td>{r.source}</td><td>{r.status}</td><td>{r.bytes ?? ""}</td><td>{r.sha256?.slice(0, 16) ?? ""}</td></tr>
                ))}
              </tbody>
            </table>
          </details>
        )}
      </section>
    </>
  );
}

function Upload({ onDone }: { onDone: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [exposure, setExposure] = useState("");
  const [criticality, setCriticality] = useState("");
  const [app, setApp] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!file) return;
    const params = new URLSearchParams();
    if (app) params.set("app", app);
    if (exposure) params.set("exposure", exposure);
    if (criticality) params.set("criticality", criticality);
    setBusy(true);
    setError(null);
    try {
      const type = file.name.toLowerCase().endsWith(".csv") ? "text/csv" : "application/json";
      setResult(await api<ScanResult>(`/api/v1/sboms?${params}`, { method: "POST", body: file, headers: { "Content-Type": type } }));
      onDone();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="upload-h">
      <h2 id="upload-h">Upload an SBOM</h2>
      <p className="muted">CycloneDX JSON or CSV, one asset per upload. Re-uploading an asset reconciles its findings.</p>
      <form className="row" onSubmit={submit}>
        <label>File<input type="file" accept=".json,.csv" onChange={(e) => setFile(e.target.files?.[0] ?? null)} required /></label>
        <label>Asset name (optional)<input value={app} onChange={(e) => setApp(e.target.value)} placeholder="from SBOM metadata" /></label>
        <label>Exposure
          <select value={exposure} onChange={(e) => setExposure(e.target.value)}>
            <option value="">keep / not set</option><option>internet</option><option>internal</option><option>isolated</option>
          </select>
        </label>
        <label>Criticality (0.5–1.0)<input type="number" min={0.5} max={1} step={0.05} value={criticality} onChange={(e) => setCriticality(e.target.value)} /></label>
        <button disabled={busy || !file}>{busy ? "Scanning… (about 10 s)" : "Upload and scan"}</button>
      </form>
      <ErrorBox error={error} />
      {result && (
        <p role="status">
          Scan {result.scan_id} of <b>{result.asset}</b>: {result.stats.findings} findings ({result.new} new, {result.still_open} still open,{" "}
          {result.reopened} reopened, {result.resolved} resolved).
          {Object.keys(result.skipped_components).length > 0 && <> Skipped: {JSON.stringify(result.skipped_components)}.</>}
        </p>
      )}
    </section>
  );
}
