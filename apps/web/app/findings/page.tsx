"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Fragment, Suspense, useEffect, useState } from "react";
import { BandBadge, ErrorBox, Icon, Loading, PageIntro, PresenceNote, RiskScore, Section, useActor, useLoad } from "@/components/ui";
import { BAND_INFO, BANDS, api, type Asset, type FindingBrief, type Ticket } from "@/lib/api";

const PAGE = 50;
const SORTS = [
  { value: "priority", label: "Priority" },
  { value: "risk_desc", label: "Highest risk" },
  { value: "risk_asc", label: "Lowest risk" },
  { value: "package", label: "Package A–Z" },
  { value: "newest", label: "Newest" },
];

export default function FindingsPage() {
  return (
    <Suspense fallback={<Loading />}>
      <Findings />
    </Suspense>
  );
}

function Findings() {
  const params = useSearchParams();
  const actor = useActor();
  const [assetId, setAssetId] = useState(params.get("asset_id") ?? "");
  const [priority, setPriority] = useState(params.get("priority") ?? "");
  const [status, setStatus] = useState("open");
  const [team, setTeam] = useState("");
  const [sort, setSort] = useState("priority");
  const [text, setText] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<number[]>([]);
  const [title, setTitle] = useState("");
  const [made, setMade] = useState<Ticket | null>(null);
  const [ticketError, setTicketError] = useState<unknown>(null);

  // Debounce typing so each keystroke does not hit the API.
  useEffect(() => {
    const t = setTimeout(() => {
      setSearch(text.trim());
      setOffset(0);
    }, 300);
    return () => clearTimeout(t);
  }, [text]);

  const assets = useLoad<Asset[]>("/api/v1/assets");
  const teams = [...new Set((assets.data ?? []).map((a) => a.owner_team).filter(Boolean))] as string[];
  const names = new Map(assets.data?.map((a) => [a.id, a.name]));
  const q = new URLSearchParams({ status, sort, limit: String(PAGE), offset: String(offset) });
  if (assetId) q.set("asset_id", assetId);
  if (priority) q.set("priority", priority);
  if (team) q.set("team", team);
  if (search) q.set("search", search);
  const page = useLoad<{ total: number; items: FindingBrief[] }>(`/api/v1/findings?${q}`);
  const reset = (fn: () => void) => {
    fn();
    setOffset(0);
  };
  const toggle = (id: number) => setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
  const filtered = !!(assetId || priority || team || text || status !== "open" || sort !== "priority");
  // Band and status are shown once (as a group heading or the active tab) instead of on every row.
  const grouped = sort === "priority" && !priority;
  const showBand = sort !== "priority" && !priority;
  const showStatus = status === "all";
  const cols = 6 + (showStatus ? 1 : 0);

  // One ticket can cover several open findings of the same application; the API rejects mixed applications.
  async function ticketSelected() {
    setTicketError(null);
    setMade(null);
    try {
      const body = { finding_ids: selected, ...(title.trim() ? { title: title.trim() } : {}) };
      setMade(await api<Ticket>("/api/v1/tickets", { method: "POST", body: JSON.stringify(body) }));
      setSelected([]);
      setTitle("");
    } catch (e) {
      setTicketError(e);
    }
  }

  return (
    <>
      <PageIntro
        title="Findings"
        lede="Every known vulnerability found in your applications, ranked by risk. Open one to see why it ranks where it does."
        aim="Decide what to fix first, with the reason for every ranking one click away."
        audience="Analysts triaging work; engineers checking what affects their service."
        does="Lists matched vulnerabilities with their risk score. Select open findings to group them into one remediation ticket."
        flow={[
          { label: "SBOM components" },
          { label: "OSV match", sub: "version in affected range" },
          { label: "Risk score", sub: "0–100, banded P0–P3", on: true },
          { label: "Investigation", sub: "open a row" },
          { label: "Ticket" },
        ]}
      />

      <div className="toolbar" role="search">
        <label className="field grow">
          <span>Search</span>
          <span className="search">
            <Icon name="search" size={16} />
            <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Package or vulnerability ID, e.g. log4j or CVE-2021-44228" />
          </span>
        </label>
        <label className="field">
          <span>Application</span>
          <select value={assetId} onChange={(e) => reset(() => setAssetId(e.target.value))}>
            <option value="">All applications</option>
            {assets.data?.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span>Team</span>
          <select value={team} onChange={(e) => reset(() => setTeam(e.target.value))}>
            <option value="">All teams</option>
            {teams.map((t) => (
              <option key={t}>{t}</option>
            ))}
          </select>
        </label>
        <label className="field">
          <span>Status</span>
          <select value={status} onChange={(e) => reset(() => setStatus(e.target.value))}>
            <option value="open">Open</option>
            <option value="resolved">Resolved</option>
            <option value="all">All</option>
          </select>
        </label>
        <label className="field">
          <span>Sort by</span>
          <select value={sort} onChange={(e) => reset(() => setSort(e.target.value))}>
            {SORTS.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </select>
        </label>
        <button
          type="button"
          className="btn ghost fit"
          disabled={!filtered}
          onClick={() =>
            reset(() => {
              setAssetId("");
              setPriority("");
              setTeam("");
              setText("");
              setStatus("open");
              setSort("priority");
            })
          }
        >
          Reset
        </button>
      </div>

      {made && (
        <div className="success" role="status" style={{ marginTop: 20 }}>
          Ticket #{made.id} created for {made.finding_ids.length} finding{made.finding_ids.length > 1 ? "s" : ""}, due {made.due_at.slice(0, 10)}.{" "}
          <Link href="/tickets">Open tickets</Link>
        </div>
      )}

      <Section
        title={page.data ? `${page.data.total.toLocaleString()} ${status === "all" ? "" : `${status} `}finding${page.data.total === 1 ? "" : "s"}` : "Findings"}
        desc="Risk runs from 0 to 100 and its band sets the fix deadline. KEV marks vulnerabilities known to be exploited somewhere in the world."
      >
        <div className="panel flush">
          <div className="tabs" role="group" aria-label="Priority">
            {["", ...BANDS].map((b) => (
              <button key={b || "all"} type="button" aria-pressed={priority === b} onClick={() => reset(() => setPriority(b))}>
                {b ? (
                  <>
                    <i className={`dot fill-${b}`} />
                    {b} · {BAND_INFO[b as keyof typeof BAND_INFO].label}
                  </>
                ) : (
                  "All priorities"
                )}
              </button>
            ))}
          </div>
          <div style={{ padding: page.error ? 16 : 0 }}>
            <ErrorBox error={page.error} />
          </div>
          {!page.data && !page.error && (
            <div style={{ padding: 16 }}>
              <Loading lines={5} />
            </div>
          )}
          {page.data?.total === 0 && <p className="empty">No findings match these filters.</p>}
          {page.data && page.data.items.length > 0 && (
            <>
              <table>
                <thead>
                  <tr>
                    <th style={{ width: 44 }}>
                      <span className="sr-only">Select</span>
                    </th>
                    <th>Vulnerability</th>
                    <th>Package</th>
                    <th>Installed</th>
                    <th>Fixed in</th>
                    <th>Risk</th>
                    {showStatus && <th>Status</th>}
                  </tr>
                </thead>
                <tbody>
                  {page.data.items.map((f, i, all) => (
                    <Fragment key={f.id}>
                      {grouped && f.band !== all[i - 1]?.band && (
                        <tr className="group">
                          <td colSpan={cols}>
                            <BandBadge band={f.band} long /> <span style={{ marginLeft: 8 }}>risk {BAND_INFO[f.band].range} · fix within {BAND_INFO[f.band].sla} days</span>
                          </td>
                        </tr>
                      )}
                      <tr>
                        <td>
                          <input
                            type="checkbox"
                            aria-label={`Select ${f.vuln_group} in ${f.package}`}
                            disabled={f.status !== "open"}
                            checked={selected.includes(f.id)}
                            onChange={() => toggle(f.id)}
                          />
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
                        <td>
                          <span className="mono">{f.package}</span>
                          <span className="muted small ellipsis">
                            {f.ecosystem} · {names.get(f.asset_id) ?? `app ${f.asset_id}`}
                          </span>
                        </td>
                        <td className="mono">{f.version}</td>
                        <td className="mono">{f.fixed ?? <span className="muted small">no known fix</span>}</td>
                        <td className="nowrap">
                          {showBand && (
                            <span style={{ marginRight: 12 }}>
                              <BandBadge band={f.band} />
                            </span>
                          )}
                          <RiskScore risk={f.risk} band={f.band} />
                        </td>
                        {showStatus && <td>{f.status === "open" ? <span className="tag">Open</span> : <span className="tag ok">Resolved</span>}</td>}
                      </tr>
                    </Fragment>
                  ))}
                </tbody>
              </table>
              <div className="pager">
                <button className="btn sm ghost" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
                  Previous
                </button>
                <span>
                  {offset + 1}–{Math.min(offset + PAGE, page.data.total)} of {page.data.total}
                </span>
                <button className="btn sm ghost" disabled={offset + PAGE >= page.data.total} onClick={() => setOffset(offset + PAGE)}>
                  Next
                </button>
              </div>
            </>
          )}
        </div>
        <div style={{ marginTop: 14 }}>
          <PresenceNote />
        </div>

        {selected.length > 0 && (
          <div className="selection-bar">
            <b>{selected.length} selected</b>
            <input value={title} maxLength={300} onChange={(e) => setTitle(e.target.value)} placeholder="Ticket title (optional)" style={{ flex: "1 1 220px" }} />
            <button className="btn" onClick={ticketSelected} disabled={!actor} title={actor ? undefined : "Choose a profile in the sidebar first"}>
              Create one ticket
            </button>
            <button className="btn ghost" onClick={() => setSelected([])}>
              Clear
            </button>
            <span className="muted small" style={{ flexBasis: "100%" }}>
              {actor ? "All selected findings must belong to one application." : "Choose a profile in the sidebar to create tickets."}
            </span>
            {ticketError ? (
              <div style={{ flexBasis: "100%" }}>
                <ErrorBox error={ticketError} />
              </div>
            ) : null}
          </div>
        )}
      </Section>
    </>
  );
}
