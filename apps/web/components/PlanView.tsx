"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { Fragment, useState } from "react";
import { ErrorBox, Icon, Loading, PageIntro, Section, Stat, useActor, useLoad } from "@/components/ui";
import { api, when, type Asset, type Plan, type PlanList, type Ticket } from "@/lib/api";

const STATUS: Record<string, { label: string; cls: string; text: string }> = {
  clean: { label: "Clears all", cls: "ok", text: "The target version is affected by no known advisory." },
  residual: { label: "Partial", cls: "warn", text: "The target still has advisories with no fix yet." },
  no_known_fix: { label: "No fix yet", cls: "danger", text: "No release fixes this package's vulnerabilities." },
};

export function PlanView({ assetId }: { assetId: string | null }) {
  const router = useRouter();
  const assets = useLoad<Asset[]>("/api/v1/assets");
  const id = assetId ?? (assets.data?.[0] ? String(assets.data[0].id) : null);
  const plans = useLoad<PlanList>(id ? `/api/v1/plans/${id}` : null);
  const asset = assets.data?.find((a) => String(a.id) === id);
  const rows = plans.data?.plans ?? [];
  const fixable = rows.filter((p) => p.target && p.finding_ids.length);
  const maxRisk = Math.max(1, ...rows.map((p) => p.risk_removed));

  return (
    <>
      <PageIntro
        title="Upgrade plans"
        lede="The smallest set of package upgrades that removes the most risk, worked out for each application from its latest scan."
        aim="Turn many findings into a few concrete upgrades, ordered by how much risk each one removes."
        audience="Engineers scheduling fixes; leads deciding what goes into the next release."
        does="Shows one recommended version per package, re-checked against every advisory, with the findings each upgrade clears."
        flow={[
          { label: "Latest scan", sub: "per application" },
          { label: "Candidate versions", sub: "from advisory fix data" },
          { label: "Re-check target", sub: "against all advisories" },
          { label: "Rank", sub: "by risk removed", on: true },
          { label: "Ticket" },
        ]}
      />

      <div className="toolbar">
        <label className="field" style={{ flex: "0 1 320px" }}>
          <span>Application</span>
          <select value={id ?? ""} onChange={(e) => router.push(`/plans/${e.target.value}`)} disabled={!assets.data?.length}>
            {assets.data?.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>
        </label>
        {plans.data && (
          <span className="muted small fit" style={{ paddingBottom: 10 }}>
            From scan #{plans.data.scan_id}, {when(plans.data.created_at)} UTC
          </span>
        )}
        {asset && (
          <Link href={`/findings?asset_id=${asset.id}`} className="small fit" style={{ marginLeft: "auto", paddingBottom: 10 }}>
            This application&apos;s findings →
          </Link>
        )}
      </div>

      <div style={{ marginTop: 20 }}>
        <ErrorBox error={assets.error ?? plans.error} />
      </div>
      {assets.data?.length === 0 && (
        <div className="empty-state">
          <Icon name="layers" size={30} />
          <h2>No applications yet</h2>
          <p>Plans are worked out from each application&apos;s latest scan.</p>
          <Link href="/upload" className="btn">
            Upload SBOM <Icon name="arrow" size={16} />
          </Link>
        </div>
      )}
      {id && !plans.data && !plans.error && <Loading lines={5} />}

      {plans.data && (
        <>
          <div className="stats">
            <Stat label="Packages to upgrade" value={fixable.length} hint={`of ${rows.length} affected packages`} />
            <Stat label="Findings cleared" dot="accent" value={fixable.reduce((n, p) => n + p.finding_ids.length, 0)} hint="open findings fixed by these upgrades" />
            <Stat label="Risk removed" value={rows.reduce((n, p) => n + p.risk_removed, 0).toFixed(0)} hint="sum of risk points" />
            <Stat label="Major upgrades" value={rows.filter((p) => p.major_jump).length} hint="may need code changes" />
          </div>

          <Section title="Recommended upgrades" desc="Ordered by risk removed. A ticket created here covers every open finding the upgrade clears.">
            <div className="panel flush">
              {rows.length === 0 ? (
                <p className="empty">No affected packages in the latest scan.</p>
              ) : (
                <table>
                  <thead>
                    <tr>
                      <th>Package</th>
                      <th>Upgrade</th>
                      <th>Result</th>
                      <th className="num">Findings</th>
                      <th style={{ width: "24%" }}>Risk removed</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((p) => (
                      <PlanRow key={`${p.ecosystem}:${p.package}`} p={p} maxRisk={maxRisk} />
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </Section>
        </>
      )}
    </>
  );
}

function PlanRow({ p, maxRisk }: { p: Plan; maxRisk: number }) {
  const actor = useActor();
  const [ticket, setTicket] = useState<Ticket | null>(null);
  const [error, setError] = useState<unknown>(null);
  const st = STATUS[p.status] ?? { label: p.status, cls: "", text: "" };

  async function create() {
    setError(null);
    try {
      setTicket(
        await api<Ticket>("/api/v1/tickets", {
          method: "POST",
          body: JSON.stringify({ finding_ids: p.finding_ids, title: `Upgrade ${p.package} to ${p.target}` }),
        }),
      );
    } catch (e) {
      setError(e);
    }
  }

  return (
    <Fragment>
      <tr>
        <td>
          <b className="mono" style={{ overflowWrap: "anywhere" }}>
            {p.package}
          </b>
          <span className="muted small ellipsis">{p.ecosystem}</span>
          {p.remaining_at_target.length > 0 && <span className="small muted">Still affected at target: {p.remaining_at_target.join(", ")}</span>}
        </td>
        <td className="mono nowrap">
          {p.current} <span className="muted">→</span> {p.target ? <b style={{ color: "var(--accent-ink)" }}>{p.target}</b> : <span className="muted">none</span>}
        </td>
        <td>
          <span className="row" style={{ gap: 6 }}>
            <span className={`tag ${st.cls}`} title={st.text}>
              {st.label}
            </span>
            {p.major_jump && (
              <span className="tag warn" title="The major version changes; expect breaking changes">
                Major
              </span>
            )}
          </span>
        </td>
        <td className="num">{p.finding_ids.length}</td>
        <td>
          <span className="row" style={{ gap: 10, flexWrap: "nowrap" }}>
            <span className="bar-track" style={{ flex: 1 }}>
              <span className="bar-fill" style={{ width: `${(100 * p.risk_removed) / maxRisk}%` }} />
            </span>
            <span className="bar-value" style={{ minWidth: 44 }}>
              {p.risk_removed.toFixed(1)}
            </span>
          </span>
        </td>
        <td className="num">
          {ticket ? (
            <Link href="/tickets" className="tag ok">
              Ticket #{ticket.id}
            </Link>
          ) : (
            <button className="btn sm ghost" disabled={!p.target || p.finding_ids.length === 0 || !actor} onClick={create} title={actor ? undefined : "Choose a profile in the sidebar first"}>
              Create ticket
            </button>
          )}
        </td>
      </tr>
      {error ? (
        <tr className="expanded">
          <td colSpan={6}>
            <ErrorBox error={error} />
          </td>
        </tr>
      ) : null}
    </Fragment>
  );
}
