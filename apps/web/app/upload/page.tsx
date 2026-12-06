"use client";

import Link from "next/link";
import { useState } from "react";
import { BandBadge, ErrorBox, Icon, Notice, PageIntro, Section, useActor, useLoad } from "@/components/ui";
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

  return (
    <>
      <PageIntro
        title="Upload SBOM"
        lede="Add or refresh one application's software inventory. It is scanned immediately and that application's findings are updated."
        aim="Bring an application's dependency list in, with the context needed to rank its risk."
        audience="Analysts and engineers who own an application's build or release."
        does="Choose a file, describe the application, and start a scan. Re-uploading the same application reconciles its findings."
        flow={[
          { label: "SBOM file", sub: "your inventory" },
          { label: "Validate", sub: "format, size, fields" },
          { label: "Match", sub: "against OSV advisories" },
          { label: "Score", sub: "with your context" },
          { label: "Findings", sub: "new, still open, resolved", on: true },
        ]}
      />

      <form onSubmit={submit}>
        <Section title="1 · Inventory file" desc="One application per file, up to 20 MB and 50,000 components.">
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
            <Icon name={file ? "file" : "upload"} size={30} />
            {file ? (
              <>
                <b>{file.name}</b>
                <span className="muted small">{(file.size / 1024).toFixed(1)} KB · click to choose a different file</span>
              </>
            ) : (
              <>
                <b>Drop a file here or click to browse</b>
                <span className="muted small">e.g. shop-api.cdx.json (CycloneDX 1.4+ JSON) or shop-api.csv</span>
              </>
            )}
          </label>
          <div className="grid-2 small muted" style={{ marginTop: 18, gap: 28 }}>
            <p style={{ margin: 0 }}>
              <b style={{ color: "var(--text)" }}>CycloneDX JSON</b> needs <code>&quot;bomFormat&quot;: &quot;CycloneDX&quot;</code> and a package URL per component, e.g.{" "}
              <code>pkg:pypi/django@4.2.1</code>. Scope <code>required</code> counts as runtime; <code>optional</code> or <code>excluded</code> as development.
            </p>
            <p style={{ margin: 0 }}>
              <b style={{ color: "var(--text)" }}>CSV</b> needs the header <code>app, owner_team, package, version, ecosystem, scope</code>. Ecosystem is <code>pypi</code>,{" "}
              <code>npm</code>, <code>maven</code> (as <code>group:artifact</code>) or <code>go</code>. Other ecosystems are skipped and counted.
            </p>
          </div>
        </Section>

        <Section title="2 · Application details" desc="Optional. Leave a field blank to keep the value saved for this application.">
          <div className="grid-2" style={{ gap: 20 }}>
            <label className="field">
              <span>Application name</span>
              <input value={app} onChange={(e) => setApp(e.target.value)} placeholder="Taken from the SBOM if blank" list="known-apps" maxLength={200} />
              <datalist id="known-apps">{assets.data?.map((a) => <option key={a.id} value={a.name} />)}</datalist>
              <span className="help">Use an existing name to update that application.</span>
            </label>
            <label className="field">
              <span>Owning team</span>
              <input value={team} onChange={(e) => setTeam(e.target.value)} placeholder="e.g. payments-platform" list="known-teams" maxLength={200} />
              <datalist id="known-teams">{teams.map((t) => <option key={t} value={t} />)}</datalist>
              <span className="help">Used to filter findings by team.</span>
            </label>
          </div>
        </Section>

        <Section
          title="3 · Exposure"
          desc="How reachable the application is. Wider exposure raises risk because more people can try to attack it."
          actions={
            exposure && (
              <button type="button" className="btn link small" onClick={() => setExposure("")}>
                Clear choice
              </button>
            )
          }
        >
          <div className="choices" role="radiogroup" aria-label="Exposure">
            {EXPOSURE.map((x) => (
              <label key={x.value} className="choice">
                <input type="radio" name="exposure" value={x.value} checked={exposure === x.value} onChange={() => setExposure(x.value)} />
                <span className="spread" style={{ flexWrap: "nowrap" }}>
                  <b>{x.label}</b>
                  <span className="mono">×{x.factor.toFixed(1)}</span>
                </span>
                <span>{x.text}</span>
              </label>
            ))}
          </div>
          <p className="help" style={{ marginTop: 10 }}>
            Blank keeps the saved value. A new application is then assumed internet-facing, and the assumption is shown on each finding.
          </p>
        </Section>

        <Section title="4 · Business criticality" desc="How much harm a compromise would cause: a number from 0.50 to 1.00 that scales every finding's risk.">
          <div className="stack-sm">
            <div className="spread">
              <label className="check">
                <input type="checkbox" checked={critSet} onChange={(e) => setCritSet(e.target.checked)} /> Set criticality for this upload
              </label>
              <span className="stat-value" style={{ fontSize: "1.5rem", opacity: critSet ? 1 : 0.4 }}>
                {crit.toFixed(2)} <span className="muted small">{critBand?.label}</span>
              </span>
            </div>
            <input type="range" min={0.5} max={1} step={0.05} value={crit} disabled={!critSet} aria-label="Criticality" onChange={(e) => setCrit(Number(e.target.value))} />
            <div className="choices">
              {CRITICALITY.map((r) => (
                <div key={r.label} className={`choice${critSet && r === critBand ? " on" : ""}`}>
                  <span className="spread" style={{ flexWrap: "nowrap" }}>
                    <b>{r.label}</b>
                    <span className="mono">
                      {r.from.toFixed(2)}–{r.to.toFixed(2)}
                    </span>
                  </span>
                  <span>{r.text}</span>
                </div>
              ))}
            </div>
            <span className="help">The labels guide the choice. The score uses the exact number set.</span>
          </div>
        </Section>

        <Section title="Impact preview" desc="How these choices cap the highest score any finding in this application can reach.">
          <div className="panel">
            <div className="spread" style={{ alignItems: "flex-start", gap: 24 }}>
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
              <div className="stack-sm" style={{ gap: 6 }}>
                <span className="small">
                  Highest possible risk <b>{ceiling}</b> / 100
                </span>
                <span className="row small" style={{ gap: 12 }}>
                  Reachable:
                  {reachable.map((b) => (
                    <BandBadge key={b} band={b as Band} />
                  ))}
                </span>
              </div>
            </div>
            <p className="muted small" style={{ margin: "16px 0 0" }}>
              Development-only dependencies are multiplied by 0.4. A vulnerability on the CISA known-exploited list in an internet-facing runtime dependency is always P0.
            </p>
          </div>

          <div className="stack-sm" style={{ marginTop: 24 }}>
            {!actor && <Notice tone="warn">Choose a profile in the sidebar first. Uploads are recorded under that name.</Notice>}
            <div className="row">
              <button className="btn lg" disabled={busy || !file || !actor}>
                <Icon name="upload" size={16} /> {busy ? "Scanning… (about 10–40 s)" : "Upload and scan"}
              </button>
              {!file && <span className="muted small">Choose a file in step 1.</span>}
            </div>
            <ErrorBox error={error} />
            {result && <ResultCard r={result} />}
          </div>
        </Section>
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
