"use client";

import Link from "next/link";
import { BandBadge, BandBar, BandLegend, ErrorBox, Icon, Loading, PageIntro, PresenceNote, RiskScore, Section, Stat, useLoad } from "@/components/ui";
import { BAND_INFO, BANDS, when, type Asset, type AuditEntry, type Band, type FindingBrief, type IngestRun, type Ticket } from "@/lib/api";

type IngestRuns = { latest_age_hours: Record<string, number>; runs: IngestRun[] };
const CLOSED = new Set(["VERIFIED", "FALSE_POSITIVE", "NOT_APPLICABLE"]);
const STALE_HOURS = 72;
const EXPOSURE: Record<string, string> = { internet: "Internet-facing", internal: "Internal", isolated: "Isolated" };

export default function Overview() {
  const assets = useLoad<Asset[]>("/api/v1/assets");
  // Nothing else is worth fetching until the first SBOM exists: a fresh setup shows only the way in.
  const has = !!assets.data?.length;
  const top = useLoad<{ total: number; items: FindingBrief[] }>(has ? "/api/v1/findings?limit=8" : null);
  const tickets = useLoad<Ticket[]>(has ? "/api/v1/tickets" : null);
  const scans = useLoad<AuditEntry[]>(has ? "/api/v1/audit?action=scan.created&limit=6" : null);
  const feeds = useLoad<IngestRuns>(has ? "/api/v1/ingest-runs?limit=20" : null);

  // The combined ("master") inventory: every application's open findings added together.
  const totals: Partial<Record<Band, number>> = {};
  for (const a of assets.data ?? []) for (const b of BANDS) totals[b] = (totals[b] ?? 0) + (a.open_by_band[b] ?? 0);
  const total = BANDS.reduce((n, b) => n + (totals[b] ?? 0), 0);
  const open = tickets.data?.filter((t) => !CLOSED.has(t.state)) ?? [];
  const names = new Map(assets.data?.map((a) => [a.id, a.name]));

  return (
    <>
      <PageIntro
        title="Overview"
        lede="The combined picture across every application you have uploaded: how much open risk there is, where it sits, and what is being fixed."
        aim="Show the security posture of all applications in one place."
        audience="Security leads and analysts starting their day; managers who need a status summary."
        does="Adds up open findings from each application's latest scan, lists the most urgent ones, and shows ticket and data-feed status."
        flow={[
          { label: "Latest scans", sub: "one per application" },
          { label: "Open findings", sub: "combined inventory", on: true },
          { label: "Priorities", sub: "P0 to P3" },
          { label: "Tickets", sub: "fixes in progress" },
        ]}
      />

      <div style={{ marginTop: 24 }}>
        <ErrorBox error={assets.error} />
      </div>
      {!assets.data && !assets.error && <Loading lines={4} />}

      {assets.data?.length === 0 && (
        <div className="empty-state">
          <Icon name="upload" size={30} />
          <h2>No applications yet</h2>
          <p>Upload a software bill of materials. Combined risk, the most urgent findings and fix progress appear here as applications are added.</p>
          <Link href="/upload" className="btn">
            Upload SBOM <Icon name="arrow" size={16} />
          </Link>
        </div>
      )}

      {has && (
        <>
          <div className="stats">
            <Stat label="Open findings" value={total.toLocaleString()} hint={`across ${assets.data!.length} application${assets.data!.length === 1 ? "" : "s"}`} />
            <Stat label="Critical (P0)" dot="P0" value={(totals.P0 ?? 0).toLocaleString()} hint="fix within 7 days" />
            <Stat label="Open tickets" value={tickets.data ? open.length : "–"} hint={tickets.data ? `${open.filter((t) => t.overdue).length} overdue` : undefined} />
            <Stat label="Verified fixes" dot="accent" value={tickets.data ? tickets.data.filter((t) => t.state === "VERIFIED").length : "–"} hint="confirmed by a re-scan" />
          </div>

          <Section title="Risk distribution" desc="Open findings by priority band. The band comes from the risk score and sets the fix deadline.">
            <div className="panel stack">
              <BandLegend counts={totals} />
              <BandBar counts={totals} />
              <DotMatrix counts={totals} />
            </div>
          </Section>

          <Section title="Most urgent now" desc="The highest-priority open findings across all applications." actions={<Link href="/findings" className="small">All findings →</Link>}>
            <ErrorBox error={top.error} />
            {!top.data && !top.error && <Loading />}
            {top.data && (
              <div className="panel flush">
                {top.data.items.length === 0 ? (
                  <p className="empty">No open findings.</p>
                ) : (
                  <table>
                    <thead>
                      <tr>
                        <th>Priority</th>
                        <th>Vulnerability</th>
                        <th>Package</th>
                        <th>Application</th>
                        <th>Risk</th>
                      </tr>
                    </thead>
                    <tbody>
                      {top.data.items.map((f) => (
                        <tr key={f.id}>
                          <td>
                            <BandBadge band={f.band} long />
                          </td>
                          <td>
                            <Link href={`/findings/${f.id}`} className="mono">
                              {f.vuln_group}
                            </Link>
                            {f.kev && (
                              <span className="tag danger" style={{ marginLeft: 8 }} title={`On the CISA Known Exploited Vulnerabilities list since ${f.kev.date_added}`}>
                                KEV
                              </span>
                            )}
                          </td>
                          <td className="mono">
                            {f.package}@{f.version}
                          </td>
                          <td>{names.get(f.asset_id)}</td>
                          <td>
                            <RiskScore risk={f.risk} band={f.band} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}
            <div style={{ marginTop: 14 }}>
              <PresenceNote />
            </div>
          </Section>

          <Section title="Applications" desc="Each uploaded application with its context. Exposure and criticality scale every score in that application.">
            <div className="panel flush">
              <table>
                <thead>
                  <tr>
                    <th>Application</th>
                    <th>Team</th>
                    <th>Exposure</th>
                    <th className="num">Criticality</th>
                    <th style={{ width: "30%" }}>Open findings by band</th>
                    <th className="num">Total</th>
                  </tr>
                </thead>
                <tbody>
                  {assets.data!.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <b>{a.name}</b>
                      </td>
                      <td className="muted">{a.owner_team ?? "–"}</td>
                      <td>{a.exposure ? EXPOSURE[a.exposure] ?? a.exposure : <span className="muted">Internet-facing (assumed)</span>}</td>
                      <td className="num">{a.criticality?.toFixed(2) ?? <span className="muted">0.75 (default)</span>}</td>
                      <td>
                        <div className="stack-sm" style={{ gap: 6 }}>
                          <BandBar counts={a.open_by_band} />
                          <span className="muted small">{BANDS.map((b) => `${b} ${a.open_by_band[b] ?? 0}`).join(" · ")}</span>
                        </div>
                      </td>
                      <td className="num">
                        <b>{BANDS.reduce((s, b) => s + (a.open_by_band[b] ?? 0), 0)}</b>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>

          <div className="fit-col">
            <Section title="Recent scans" desc="The latest SBOM uploads and what changed in each." actions={<Link href="/audit" className="small">Audit log →</Link>}>
              <ErrorBox error={scans.error} />
              {scans.data && (
                <div className="panel flush">
                  <table>
                    <thead>
                      <tr>
                        <th>When (UTC)</th>
                        <th>Application</th>
                        <th>By</th>
                        <th className="num">New</th>
                        <th className="num">Resolved</th>
                      </tr>
                    </thead>
                    <tbody>
                      {scans.data.map((s) => {
                        const d = s.detail as { asset_id?: number; new?: number; resolved?: number };
                        return (
                          <tr key={s.id}>
                            <td className="nowrap">{when(s.at)}</td>
                            <td>{(d.asset_id && names.get(d.asset_id)) || `Scan ${s.entity_id}`}</td>
                            <td className="muted">{s.actor}</td>
                            <td className="num">{d.new ?? 0}</td>
                            <td className="num">{d.resolved ?? 0}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </Section>
            <Section title="Data freshness" desc={`Flagged after ${STALE_HOURS} hours.`}>
              <ErrorBox error={feeds.error} />
              {feeds.data && (
                <div className="panel flush">
                  <table>
                    <thead>
                      <tr>
                        <th>Feed</th>
                        <th className="num">Age</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.keys(feeds.data.latest_age_hours).length === 0 && (
                        <tr>
                          <td colSpan={2} className="muted">
                            No snapshots downloaded.
                          </td>
                        </tr>
                      )}
                      {Object.entries(feeds.data.latest_age_hours)
                        .sort()
                        .map(([s, h]) => (
                          <tr key={s}>
                            <td className="mono">{s}</td>
                            <td className="num nowrap">
                              {h < 48 ? `${h} h` : `${Math.round(h / 24)} days`}
                              {h > STALE_HOURS && (
                                <span className="tag" style={{ marginLeft: 8 }}>
                                  stale
                                </span>
                              )}
                            </td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Section>
          </div>
        </>
      )}
    </>
  );
}

/** One dot per finding (or per N findings when there are many), coloured and ordered by band. */
function DotMatrix({ counts }: { counts: Partial<Record<Band, number>> }) {
  const total = BANDS.reduce((n, b) => n + (counts[b] ?? 0), 0);
  if (!total) return <p className="empty">No open findings.</p>;
  const per = Math.max(1, Math.ceil(total / 400));
  return (
    <div className="stack-sm">
      <div className="dots" role="img" aria-label={`Dot chart, one dot per ${per} findings`}>
        {BANDS.flatMap((b) =>
          Array.from({ length: Math.ceil((counts[b] ?? 0) / per) }, (_, i) => <i key={`${b}${i}`} className={`fill-${b}`} title={`${b} · ${BAND_INFO[b].label}: ${counts[b]} findings`} />),
        )}
      </div>
      <span className="muted small">1 dot = {per === 1 ? "1 finding" : `up to ${per} findings`}</span>
    </div>
  );
}
