"use client";

import Link from "next/link";
import { useState } from "react";
import { BandBadge, ErrorBox, Icon, PageIntro, useActor, useLoad, workflowAt } from "@/components/ui";
import { BAND_INFO, BANDS, api, type Asset, type Band, type ScanResult } from "@/lib/api";

const EXPOSURE = [
  { value: "internet", label: "Internet-facing", factor: 1.0, text: "Reachable from the public internet, such as a website or public API." },
  { value: "internal", label: "Internal", factor: 0.7, text: "Reachable only inside the company network or VPN." },
  { value: "isolated", label: "Isolated", factor: 0.4, text: "No network path from users, such as a batch job or air-gapped system." },
];

const CRITICALITY = [
  { from: 0.5, to: 0.64, label: "Low", text: "Internal tools, prototypes, no sensitive data." },
  { from: 0.65, to: 0.79, label: "Standard", text: "Normal business service. 0.75 is used when left blank." },
  { from: 0.8, to: 0.89, label: "High", text: "Customer-facing service or personal data." },
  { from: 0.9, to: 1.0, label: "Mission-critical", text: "Payments, authentication, regulated or safety systems." },
];

export default function UploadPage() {
  const actor = useActor();
  const assets = useLoad<Asset[]>("/api/v1/assets");
  const [file, setFile] = useState<File | null>(null);
  const [over, setOver] = useState(false);
  const [app, setApp] = useState("");
  const [team, setTeam] = useState("");
  const [exposure, setExposure] = useState("");
  const [crit, setCrit] = useState(0.75);
  const [critSet, setCritSet] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const teams = [...new Set((assets.data ?? []).map((a) => a.owner_team).filter(Boolean))] as string[];

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!file) return;
    const params = new URLSearchParams();
    if (app.trim()) params.set("app", app.trim());
    if (team.trim()) params.set("team", team.trim());
    if (exposure) params.set("exposure", exposure);
    if (critSet) params.set("criticality", String(crit));
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const type = file.name.toLowerCase().endsWith(".csv") ? "text/csv" : "application/json";
      setResult(await api<ScanResult>(`/api/v1/sboms?${params}`, { method: "POST", body: file, headers: { "Content-Type": type } }));
      assets.reload();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  // Context multiplier C = criticality × exposure × scope (runtime 1.0). Shown live so the effect is visible before upload.
  // Blank fields fall back to the saved application values, then to the policy defaults (0.75, internet).
  const known = assets.data?.find((a) => a.name === app.trim());
  const effCrit = critSet ? crit : (known?.criticality ?? 0.75);
  const expFactor = EXPOSURE.find((x) => x.value === (exposure || known?.exposure || "internet"))?.factor ?? 1.0;
  const c = effCrit * expFactor;
  const ceiling = Math.round(100 * c);
  const reachable = BANDS.filter((b) => b === "P3" || ceiling >= Number(BAND_INFO[b].range.split("–")[0]) || (b === "P0" && expFactor === 1));
  const critBand = CRITICALITY.find((r) => crit >= r.from && crit <= r.to + 0.001);

  const blocked = !actor ? "Choose a profile in the sidebar first." : !file ? "Choose a file first." : null;

  return (
    <>
      <PageIntro
        title="Upload SBOM"
        lede="Add or refresh one application's software inventory. It is scanned at once and that application's findings are updated."
        flow={workflowAt("Upload SBOM")}
      />

      <form onSubmit={submit} className="upload">
        <div className="stack">
          <h2 className="kicker">Inventory</h2>
          <label
            className={`drop${over ? " over" : ""}`}
            onDragOver={(e) => {
              e.preventDefault();
              setOver(true);
            }}
            onDragLeave={() => setOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setOver(false);
              setFile(e.dataTransfer.files?.[0] ?? null);
            }}
          >
            <input type="file" accept=".json,.csv,application/json,text/csv" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            <Icon name={file ? "file" : "upload"} size={28} />
            <b>{file ? file.name : "Drop a file here or click to browse"}</b>
            <span className="muted small">{file ? `${(file.size / 1024).toFixed(1)} KB · click to replace` : "CycloneDX JSON or CSV, up to 20 MB"}</span>
          </label>
          <div className="grid-2" style={{ gap: 16 }}>
            <label className="field">
              <span>Application name</span>
              <input value={app} onChange={(e) => setApp(e.target.value)} placeholder="From the SBOM if blank" list="known-apps" maxLength={200} />
              <datalist id="known-apps">{assets.data?.map((a) => <option key={a.id} value={a.name} />)}</datalist>
            </label>
            <label className="field">
              <span>Owning team</span>
              <input value={team} onChange={(e) => setTeam(e.target.value)} placeholder="e.g. payments-platform" list="known-teams" maxLength={200} />
              <datalist id="known-teams">{teams.map((t) => <option key={t} value={t} />)}</datalist>
            </label>
          </div>
        </div>

        <div className="stack">
          <div className="stack-sm">
            <div className="spread">
              <h2 className="kicker">Exposure</h2>
              {exposure && (
                <button type="button" className="btn link small" onClick={() => setExposure("")}>
                  Clear
                </button>
              )}
            </div>
            <div className="choices three" role="radiogroup" aria-label="Exposure">
              {EXPOSURE.map((x) => (
                <label key={x.value} className="choice" title={x.text}>
                  <input type="radio" name="exposure" value={x.value} checked={exposure === x.value} onChange={() => setExposure(x.value)} />
                  <b>{x.label}</b>
                  <span className="mono">×{x.factor.toFixed(1)}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="stack-sm">
            <div className="spread">
              <h2 className="kicker">Criticality</h2>
              <label className="check small">
                <input type="checkbox" checked={critSet} onChange={(e) => setCritSet(e.target.checked)} /> Set for this upload
              </label>
            </div>
            <div className="row" style={{ flexWrap: "nowrap", gap: 16, opacity: critSet ? 1 : 0.5 }}>
              <input type="range" min={0.5} max={1} step={0.05} value={crit} disabled={!critSet} aria-label="Criticality" title={critBand?.text} onChange={(e) => setCrit(Number(e.target.value))} style={{ flex: 1 }} />
              <span className="mono">{crit.toFixed(2)}</span>
              <span className="muted small" style={{ width: 110 }}>
                {critBand?.label}
              </span>
            </div>
          </div>

          <div className="stack-sm">
            <h2 className="kicker">Impact</h2>
            <div className="formula">
              <span className="term">
                {effCrit.toFixed(2)}
                <small>criticality</small>
              </span>
              <span className="op">×</span>
              <span className="term">
                {expFactor.toFixed(1)}
                <small>exposure</small>
              </span>
              <span className="op">×</span>
              <span className="term">
                1.0<small>runtime</small>
              </span>
              <span className="op">=</span>
              <span className="term result">
                {c.toFixed(2)}
                <small>context C</small>
              </span>
            </div>
            <div className="row small" style={{ gap: 10 }}>
              <span>
                Highest possible risk <b>{ceiling}</b>/100 · reachable
              </span>
              {reachable.map((b) => (
                <BandBadge key={b} band={b as Band} />
              ))}
            </div>
          </div>

          <div className="row">
            <button className="btn lg" disabled={busy || !!blocked}>
              <Icon name="upload" size={16} /> {busy ? "Scanning… (about 10–40 s)" : "Upload and scan"}
            </button>
            {blocked && <span className="muted small">{blocked}</span>}
          </div>
          <ErrorBox error={error} />
          {result && <ResultCard r={result} />}
        </div>
      </form>
    </>
  );
}

function ResultCard({ r }: { r: ScanResult }) {
  const skipped = Object.entries(r.skipped_components);
  return (
    <div className="success stack-sm" role="status">
      <b>
        Scan #{r.scan_id} of {r.asset} complete
      </b>
      <span className="small">
        {r.stats.findings} findings: {r.new} new, {r.still_open} still open, {r.reopened} reopened, {r.resolved} resolved.
      </span>
      <div className="row" style={{ gap: 18 }}>
        {BANDS.map((b) => (
          <span key={b} className="row small" style={{ gap: 6 }}>
            <BandBadge band={b} /> {r.stats.by_band[b] ?? 0}
          </span>
        ))}
      </div>
      {skipped.length > 0 && <span className="small muted">Skipped components: {skipped.map(([k, n]) => `${n} ${k.replace(/_/g, " ")}`).join(", ")}.</span>}
      <div className="row">
        <Link className="btn sm" href={`/findings?asset_id=${r.asset_id}`}>
          Review findings
        </Link>
        <Link className="btn sm ghost" href={`/plans/${r.asset_id}`}>
          Upgrade plan
        </Link>
      </div>
    </div>
  );
}
