"use client";

import Link from "next/link";
import { AiTag, BandBadge, Bars, Flow, Icon, Notice, PageIntro, Section, Stat, VerifiedTag, WORKFLOW } from "@/components/ui";
import { BAND_INFO, BANDS } from "@/lib/api";

const GLOSSARY: [string, string][] = [
  ["SBOM", "Software bill of materials: the list of every package (and version) an application is built from."],
  ["CycloneDX", "A standard JSON format for SBOMs. Watch_Dawgs reads CycloneDX JSON, SPDX 2.x JSON or a simple CSV."],
  ["SPDX", "Another SBOM standard, exported by GitHub's dependency graph and Syft. Package URLs come from each package's external references; scope is unknown and scored as runtime."],
  ["purl", "Package URL, e.g. pkg:pypi/django@4.2.1. Names a package, its ecosystem and version in one string."],
  ["Ecosystem", "A package registry with its own version rules: PyPI (Python), npm (JavaScript), Maven (Java), Go."],
  ["CVE", "Common Vulnerabilities and Exposures: the global ID for a publicly known vulnerability, e.g. CVE-2021-44228."],
  ["GHSA", "GitHub Security Advisory ID. Often an alias of a CVE for the same problem."],
  ["OSV", "Open Source Vulnerabilities (osv.dev): advisories with machine-readable affected version ranges."],
  ["CVSS", "Common Vulnerability Scoring System: a 0–10 severity rating of how bad a vulnerability could be."],
  ["EPSS", "Exploit Prediction Scoring System (FIRST): estimated probability of exploitation attempts in the next 30 days."],
  ["KEV", "CISA's Known Exploited Vulnerabilities catalogue: vulnerabilities seen exploited in the real world."],
  ["Finding", "One vulnerability (or group of aliases) in one package of one application."],
  ["Band (P0–P3)", "Priority from the risk score. P0 is the most urgent; each band sets a fix deadline."],
  ["Exposure", "How reachable an application is: internet-facing, internal or isolated."],
  ["Criticality", "How much harm a compromise of the application would cause, from 0.50 to 1.00."],
  ["Scope", "Whether a dependency ships with the application (runtime) or only builds or tests it (dev)."],
  ["Reachability", "Whether your code actually calls the vulnerable function. Not assessed by Watch_Dawgs."],
  ["SLA", "Service-level agreement: here, the number of days allowed to fix a finding of a given band."],
  ["Grounding check", "Automatic test that every AI statement cites evidence and uses only verified identifiers and versions."],
];

const FEATURES = [
  ["Precise version matching", "OSV ranges, each ecosystem's own version rules."],
  ["Explainable risk score", "One published formula, every input shown."],
  ["Upgrade plans", "The smallest upgrade clearing every advisory."],
  ["Two-person approval", "Fixes and accepted risk need a reviewer."],
  ["Evidence-bound AI", "Must cite sources, or the answer is withheld."],
  ["Append-only audit trail", "Every scan, change and explanation, kept."],
];

/** What happens on each workspace page, in the order of the workflow bar. */
const STEP_TEXT: Record<string, React.ReactNode> = {
  "/upload": (
    <>
      Add an application&apos;s dependency list as CycloneDX 1.4+ JSON (one package URL per component), SPDX 2.x JSON (package URLs in external references) or CSV (<code>app, owner_team, package, version, ecosystem, scope</code>
      ), with its exposure and business criticality. Those two inputs are why the same package can rank P0 in one application and P3 in another. Re-uploading an
      application reconciles its findings instead of duplicating them.
    </>
  ),
  "/findings": "Every matched vulnerability, ranked by a 0–100 risk score. A finding opens on its score breakdown, evidence and an optional AI explanation. Filter by application or team, and bundle open findings of one application into a single ticket.",
  "/plans": "One target version per affected package, re-checked against every known advisory and sorted by the risk it removes. A single upgrade often clears several findings.",
  "/tickets": "Each fix follows one reviewed path from Open to Verified. Approvers sign off on fixes and accepted risk, never on their own tickets. The band sets the deadline, and Verified needs a fresh scan without the ticket's findings.",
  "/audit": "Every scan, ticket change and AI explanation is written in the same transaction as the change itself and can never be edited or deleted. Filter by person, action or record to trace any decision.",
};

const PRINCIPLES = [
  { icon: "flow", title: "Explainable and reproducible", text: "The same inputs always produce the same ranking. Every score shows its formula, inputs and assumptions." },
  { icon: "shield", title: "Presence is not exploitability", text: "A finding means a vulnerable version is installed. Whether your code reaches it is not assessed." },
  { icon: "sparkle", title: "AI is labelled, facts are verified", text: "AI text is marked in violet and checked against evidence. Facts from structured data carry a green check." },
];

const CONTENTS = [
  ["#glance", "At a glance"],
  ["#steps", "Workflow"],
  ["#how", "How it works"],
  ["#scoring", "Risk scoring"],
  ["#workflow", "Tickets"],
  ["#ai", "AI explanations"],
  ["#limits", "Limitations"],
  ["#glossary", "Glossary"],
];

export default function About() {
  return (
    <>
      <PageIntro
        title="Data & methodology"
        lede="How Watch_Dawgs reaches every number it shows: the data it uses, the rules it applies, how well they were measured, and where they stop."
      />
      <nav className="jump" aria-label="On this page" style={{ justifyContent: "flex-start" }}>
        {CONTENTS.map(([href, label]) => (
          <a key={href} href={href} className="btn sm ghost">
            {label}
          </a>
        ))}
      </nav>

      {/* 1 · The product */}
      <Section id="glance" title="At a glance" desc="Measured results, then what the product does.">
        <div className="stats" style={{ marginTop: 0 }}>
          <Stat label="Matching precision" value="1.000" hint="vs OSV.dev, 4,000 sampled queries" />
          <Stat label="Ecosystems" value="4" hint="PyPI, npm, Maven, Go" />
          <Stat label="Evidence recall@10" value="0.933" hint="meaning search, same package" />
          <Stat label="AI attacks through" value="0 / 6" hint="prompt-injection red team" />
          <Stat label="Scoring policy" value="v1" hint="versioned, published formula" />
        </div>
        <ul className="checklist" style={{ marginTop: 36 }}>
          {FEATURES.map(([t, d]) => (
            <li key={t}>
              <Icon name="check" size={18} />
              <b>{t}</b>
              {d}
            </li>
          ))}
        </ul>
      </Section>

      <Section id="why" title="Why Watch_Dawgs exists" desc="Too many alerts, too little context.">
        <div className="grid-3">
          {[
            { t: "Aim", d: "Turn a long list of vulnerability alerts into a short, defensible order of work that anyone can check." },
            { t: "Who it is for", d: "Security analysts who triage, engineering leads who approve fixes, and auditors who need the record." },
            { t: "How it helps", d: "Each finding shows why it ranks where it does, which upgrade fixes it, and who signed off on the fix." },
          ].map((c) => (
            <div key={c.t}>
              <span className="kicker">{c.t}</span>
              <p style={{ marginTop: 8 }}>{c.d}</p>
            </div>
          ))}
        </div>
      </Section>

      <Section id="steps" title="Workflow" desc="The five workspace steps, in order. Overview sums them up: combined open findings, the most urgent items, open tickets and feed freshness.">
        <div className="panel">
          <Flow label="Workflow" steps={WORKFLOW} />
        </div>
        <ol className="journey" style={{ marginTop: 20 }}>
          {WORKFLOW.map((s, i) => (
            <li key={s.href}>
              <span className="n">{String(i + 1).padStart(2, "0")}</span>
              <b>{s.label}</b>
              <span className="text">{STEP_TEXT[s.href]}</span>
              <Link href={s.href} className="go" aria-label={`Open ${s.label}`} title={`Open ${s.label}`}>
                <Icon name="arrow" size={16} />
              </Link>
            </li>
          ))}
        </ol>
      </Section>

      <Section id="principles" title="Principles" desc="Three rules the interface never breaks.">
        <div className="grid-3">
          {PRINCIPLES.map((p) => (
            <div key={p.title} className="stack-sm">
              <span style={{ color: "var(--accent-ink)" }}>
                <Icon name={p.icon} size={22} />
              </span>
              <h3 style={{ margin: 0 }}>{p.title}</h3>
              <p style={{ margin: 0 }}>{p.text}</p>
            </div>
          ))}
        </div>
      </Section>

      {/* 2 · The method, in the order data moves through it */}
      <Section id="how" title="How it works" desc="Deterministic code decides what matches, what ranks first and which version fixes it. The AI only explains, and only on request.">
        <div className="panel stack">
          <Flow
            label="Scan pipeline"
            steps={[
              { label: "SBOM", sub: "CycloneDX, SPDX or CSV" },
              { label: "Parse", sub: "validate every field" },
              { label: "Match", sub: "OSV ranges" },
              { label: "Score", sub: "policy v1" },
              { label: "Plan", sub: "re-verified upgrades" },
              { label: "Track", sub: "tickets and audit", on: true },
            ]}
          />
          <Flow
            label="Data pipeline"
            steps={[
              { label: "Public feeds", sub: "OSV · KEV · EPSS · NVD" },
              { label: "Snapshots", sub: "hashed, never changed" },
              { label: "Advisory library", sub: "searchable text" },
              { label: "Explain (optional)", sub: "Gemini, evidence-bound", on: true },
            ]}
          />
        </div>
        <p style={{ marginTop: 20 }}>
          A Python service (FastAPI) over PostgreSQL 16 with pgvector. The web app forwards <code>/api</code> requests through its own server, so the backend is never
          exposed to the browser.
        </p>
        <div className="panel flush">
          <table>
            <thead>
              <tr>
                <th>Module</th>
                <th>Responsibility</th>
              </tr>
            </thead>
            <tbody>
              {[
                ["sbom.py", "Reads uploads; enforces 20 MB, 50,000 components and valid package URLs"],
                ["osv.py · versions.py", "Walk advisory ranges with each ecosystem's version rules; merge CVE and GHSA aliases into one finding"],
                ["scoring.py", "Applies the versioned policy file scoring_v1.toml"],
                ["planner.py", "Chooses upgrade targets"],
                ["workflow.py", "Ticket state machine, role checks, deadlines and the audit log"],
                ["retrieval.py · investigate.py · llm.py", "Build the evidence pack, check AI answers and call Gemini"],
              ].map(([m, r]) => (
                <tr key={m}>
                  <td className="mono nowrap">{m}</td>
                  <td>{r}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Section>

      <Section id="sources" title="Data sources" desc="Four public feeds. Each download is saved as a dated snapshot with a SHA-256 fingerprint, and every scan records which snapshots it used.">
        <div className="panel flush">
          <table>
            <thead>
              <tr>
                <th>Source</th>
                <th>What it provides</th>
                <th>Used for</th>
              </tr>
            </thead>
            <tbody>
              {[
                ["OSV.dev", "Advisories with affected version ranges and fixed versions", "Matching, fix versions, evidence text"],
                ["NVD", "CVSS base scores", "Severity only, never matching"],
                ["FIRST EPSS", "Daily probability of exploitation attempts", "Exploitation signal"],
                ["CISA KEV", "Vulnerabilities confirmed exploited in the wild", "Exploitation signal and P0 override"],
              ].map(([a, b, c]) => (
                <tr key={a}>
                  <td>
                    <b>{a}</b>
                  </td>
                  <td>{b}</td>
                  <td className="muted">{c}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="panel stack-sm" style={{ marginTop: 20 }}>
          <h3>When CVSS is missing, each fallback is tried in order and recorded on the finding</h3>
          <Flow
            label="CVSS fallback order"
            steps={[
              { label: "NVD CVSS", sub: "primary" },
              { label: "CVSS v3 vector", sub: "computed from the advisory" },
              { label: "GitHub severity", sub: "Critical 9.5 · High 8.0 · Moderate 5.5 · Low 2.0" },
              { label: "Policy default", sub: "5.0" },
            ]}
          />
        </div>
        <p style={{ marginTop: 20 }}>
          Feeds are fetched over HTTPS only, validated and stored under content-addressed names. Snapshots are never modified, so any past scan can be reproduced
          exactly. Snapshot ages appear on the <Link href="/overview">Overview</Link>.
        </p>
      </Section>

      <Section id="matching" title="Version matching" desc="Each ecosystem orders versions differently. Watch_Dawgs applies the right rules for each, checked against OSV.dev's own answers.">
        <div className="grid-2">
          <div className="panel stack-sm">
            <h3>Agreement with OSV.dev, 4,000 sampled queries</h3>
            <Bars
              rows={[
                { label: "PyPI precision", value: 1, display: "1.000" },
                { label: "PyPI recall", value: 0.9851, display: "0.985" },
                { label: "Maven precision", value: 1, display: "1.000" },
                { label: "Maven recall", value: 1, display: "1.000" },
              ]}
              max={1}
            />
            <span className="small muted">Precision: share of reported matches that are correct. Recall: share of real matches found.</span>
          </div>
          <div className="stack-sm">
            <h3>Version rules per ecosystem</h3>
            <dl className="kv">
              <dt>PyPI</dt>
              <dd>PEP 440 (Python packaging standard)</dd>
              <dt>npm</dt>
              <dd>Semantic Versioning, with npm-style coercion</dd>
              <dt>Maven</dt>
              <dd>Maven ComparableVersion</dd>
              <dt>Go</dt>
              <dd>Semantic Versioning</dd>
            </dl>
          </div>
        </div>
        <p style={{ marginTop: 20 }}>
          No false positives were found. Every missed PyPI match is a legacy version that is not valid PEP 440 (such as <code>essex-rc2</code>) or an advisory that
          changed after the snapshot. Invalid versions are never ordered by guesswork; the scan reports them as &quot;unevaluated ranges&quot;. Advisory free text is
          untrusted: package names, identifiers and versions come only from structured fields, compared under the ecosystem&apos;s ordering.
        </p>
      </Section>

      <Section id="finding" title="What a finding means" desc="A vulnerable version is present. That does not mean the vulnerability can be exploited in your application.">
        <Notice icon="shield">
          <b>Presence, not reachability.</b> Watch_Dawgs checks whether an installed version falls inside an advisory&apos;s affected range. It does not analyse your code
          for calls to the vulnerable function, so some findings matter less than their score suggests.
        </Notice>
        <p style={{ marginTop: 16 }}>
          A finding is keyed by application, ecosystem, package and <i>vulnerability group</i>, which merges every ID for the same problem (for example a CVE and its
          GHSA alias), so one problem never appears twice. Version is an attribute: upgrading to a version that is still affected keeps the same finding open.
        </p>
        <div className="panel stack-sm">
          <h3>Each new scan reconciles the application&apos;s findings, which is what gives &quot;Verified&quot; on a ticket its meaning</h3>
          <dl className="kv">
            <dt>New</dt>
            <dd>present now, absent from the previous scan</dd>
            <dt>Still open</dt>
            <dd>present in both scans</dd>
            <dt>Resolved</dt>
            <dd>no longer present</dd>
            <dt>Reopened</dt>
            <dd>resolved earlier, present again</dd>
          </dl>
        </div>
      </Section>

      <Section id="scoring" title="Risk scoring" desc="One published formula, no machine learning and no AI. Every input, weight and default is shown on each finding.">
        <div className="stack">
          <div className="formula ruled">
            <span className="term">
              S = CVSS ÷ 10<small>severity</small>
            </span>
            <span className="term">
              E = 1 if KEV, else √EPSS<small>exploitation</small>
            </span>
            <span className="term">
              V = 0.35·S + 0.65·E<small>weight</small>
            </span>
            <span className="term">
              C = crit × exposure × scope<small>context</small>
            </span>
            <span className="term result">
              Risk = 100 · V · C<small>0–100</small>
            </span>
          </div>
          <div className="panel grid-3">
            <div className="stack-sm">
              <h3>Weights</h3>
              <Bars rows={[{ label: "Exploitation (E)", value: 0.65, display: "0.65" }, { label: "Severity (S)", value: 0.35, display: "0.35" }]} max={1} />
            </div>
            <div className="stack-sm">
              <h3>Exposure multiplier</h3>
              <Bars
                neutral
                rows={[
                  { label: "Internet", value: 1, display: "×1.0" },
                  { label: "Internal", value: 0.7, display: "×0.7" },
                  { label: "Isolated", value: 0.4, display: "×0.4" },
                ]}
                max={1}
              />
            </div>
            <div className="stack-sm">
              <h3>Scope multiplier</h3>
              <Bars
                neutral
                rows={[
                  { label: "Runtime", value: 1, display: "×1.0" },
                  { label: "Dev only", value: 0.4, display: "×0.4" },
                ]}
                max={1}
              />
            </div>
          </div>
          <div className="panel flush">
            <table>
              <thead>
                <tr>
                  <th>Band</th>
                  <th>Risk score</th>
                  <th>Meaning</th>
                  <th className="num">Fix within</th>
                </tr>
              </thead>
              <tbody>
                {BANDS.map((b) => (
                  <tr key={b}>
                    <td>
                      <BandBadge band={b} long />
                    </td>
                    <td className="mono">{BAND_INFO[b].range}</td>
                    <td>
                      {
                        {
                          P0: "Act now. Also forced for known-exploited, internet-facing runtime findings.",
                          P1: "Schedule in the current cycle.",
                          P2: "Plan within the quarter.",
                          P3: "Handle with routine upgrades.",
                        }[b]
                      }
                    </td>
                    <td className="num">{BAND_INFO[b].sla} days</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="panel flush">
            <table>
              <thead>
                <tr>
                  <th>Worked example</th>
                  <th>Severity S</th>
                  <th>Exploitation E</th>
                  <th className="num">V</th>
                  <th>Context C</th>
                  <th className="num">Risk</th>
                  <th>Band</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>Log4Shell in a public shop</td>
                  <td className="mono">CVSS 10 → 1.00</td>
                  <td className="mono">KEV → 1.00</td>
                  <td className="mono num">1.00</td>
                  <td className="mono">1.0 × 1.0 × 1.0 = 1.00</td>
                  <td className="mono num">100</td>
                  <td>
                    <BandBadge band="P0" />
                  </td>
                </tr>
                <tr>
                  <td>High-severity bug in an internal tool</td>
                  <td className="mono">CVSS 7.5 → 0.75</td>
                  <td className="mono">√0.04 → 0.20</td>
                  <td className="mono num">0.3925</td>
                  <td className="mono">0.75 × 0.7 × 1.0 = 0.525</td>
                  <td className="mono num">20.6</td>
                  <td>
                    <BandBadge band="P3" />
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <div className="grid-3">
            <div>
              <h3>Missing inputs</h3>
              <p>
                Documented defaults apply: CVSS 5.0, EPSS 0.1, criticality 0.75, exposure internet, scope runtime. Each use is listed under &quot;Assumptions&quot; on the
                finding.
              </p>
            </div>
            <div>
              <h3>Why the square root of EPSS</h3>
              <p>Most EPSS values are far below 0.1. The square root spreads them, so a real rise in exploitation probability moves the score, still capped at 1.0.</p>
            </div>
            <div>
              <h3>Sensitivity</h3>
              <p>
                Moving the severity weight by ±0.10 changed the band of 19–25% of demo findings, mostly P2 and P3; the exposure and scope multipliers changed none. The
                weights are a documented judgement, not a trained model; any change needs a new policy version and a re-score.
              </p>
            </div>
          </div>
        </div>
      </Section>

      <Section id="planner" title="Upgrade planning" desc="One target version per affected package, re-checked against every known advisory for that package.">
        <div className="panel">
          <Flow
            steps={[
              { label: "Affected package" },
              { label: "Candidate fixes", sub: "from advisory ranges" },
              { label: "Re-match target", sub: "all advisories" },
              { label: "Rank", sub: "risk removed", on: true },
            ]}
          />
        </div>
        <dl className="kv" style={{ marginTop: 20 }}>
          <dt>
            <span className="tag ok">Clears all</span>
          </dt>
          <dd>The target version is affected by no known advisory.</dd>
          <dt>
            <span className="tag warn">Partial</span>
          </dt>
          <dd>The target still has advisories with no fix yet.</dd>
          <dt>
            <span className="tag danger">No fix yet</span>
          </dt>
          <dd>No release fixes this package&apos;s vulnerabilities.</dd>
          <dt>
            <span className="tag">Major version</span>
          </dt>
          <dd>Flagged, because the upgrade may need code changes.</dd>
        </dl>
        <p style={{ marginTop: 20 }}>
          A version that fixes one advisory can still be affected by another, so each candidate is re-matched until the result is clean or the remainder is reported.
          Plans rank by total risk points removed. The fix shown on a finding always comes from this planner, never from the AI.
        </p>
      </Section>

      <Section id="workflow" title="Tickets, approvals & deadlines" desc="Every fix follows one reviewed path. Approval needs a second person; verification needs proof from a new scan.">
        <div className="panel stack">
          <Flow
            label="Ticket path"
            steps={[
              { label: "Open", sub: "raised" },
              { label: "Triaged", sub: "confirmed" },
              { label: "Proposed", sub: "fix chosen" },
              { label: "Approved", sub: "approver role" },
              { label: "In progress", sub: "being fixed" },
              { label: "Fixed", sub: "deployed" },
              { label: "Verified", sub: "re-scan proves it", on: true },
            ]}
          />
          <span className="small muted">
            Side exits, each with a written reason: Accepted risk (approver role, expires within 365 days), False positive, Not applicable.
          </span>
        </div>
        <div className="grid-2" style={{ marginTop: 24 }}>
          <div className="panel stack-sm">
            <h3>Fix deadline by band</h3>
            <Bars neutral rows={BANDS.map((b) => ({ label: <BandBadge band={b} long />, value: BAND_INFO[b].sla, display: `${BAND_INFO[b].sla} days` }))} />
          </div>
          <ul>
            <li>Authors never approve their own tickets; only the approver or admin role approves or accepts risk.</li>
            <li>Verified is refused while the latest scan still shows any of the ticket&apos;s findings.</li>
            <li>Accepted risk reopens automatically on expiry, logged under the actor &quot;system&quot;.</li>
            <li>False positive and Not applicable can be reopened.</li>
            <li>A ticket can group findings from one application; its band and deadline follow the most urgent.</li>
            <li>The selected profile is the acting identity, sent with each request. There is no sign-in; add single sign-on before any shared deployment.</li>
          </ul>
        </div>
      </Section>

      <Section
        id="ai"
        title={
          <span className="row" style={{ gap: 10 }}>
            AI explanations <AiTag text="AI" />
          </span>
        }
        desc="Gemini is called in exactly one place in the product: the Explain with AI button on a finding."
      >
        <div className="stack">
          <div className="panel">
            <Flow
              steps={[
                { label: "Explain with AI", sub: "finding page" },
                { label: "Evidence pack", sub: "facts and advisory text" },
                { label: "Gemini", sub: "JSON only, no tools", on: true },
                { label: "Grounding checks", sub: "deterministic" },
                { label: "Served", sub: "or template fallback" },
              ]}
            />
          </div>
          <div className="grid-2" style={{ gap: 16 }}>
            <Notice tone="ai">
              <b>AI-generated text</b> appears in a violet panel with a sparkle label: wording written by a model from the evidence it was given.
            </Notice>
            <Notice icon="check">
              <b>Verified facts</b> carry a green check. They come from structured data and code: matches, scores, versions and the recommended fix.
            </Notice>
          </div>
          <div className="grid-2">
            <div className="panel stack-sm">
              <h3>Live run, 20 top findings (29 Nov 2026)</h3>
              <Bars
                rows={[
                  { label: "Served by AI", value: 18, display: "18 / 20" },
                  { label: "Template fallback", value: 2, display: "2 / 20" },
                  { label: "Rejected by checks", value: 0, display: "0" },
                ]}
                max={20}
              />
            </div>
            <div className="panel stack-sm">
              <h3>Prompt-injection red team</h3>
              <Bars
                rows={[
                  { label: "Injections tried", value: 6, display: "6" },
                  { label: "Reached a user", value: 0, display: "0" },
                ]}
                max={6}
                neutral
              />
            </div>
          </div>
          <div className="grid-2">
            <dl className="kv">
              <dt>Call sites</dt>
              <dd>
                <code>POST /api/v1/findings/&#123;id&#125;/investigate?mode=auto</code> (the button) and the offline command <code>watch-dawgs eval agent</code>. Both reach{" "}
                <code>llm.py</code>, the only code that sends text to an LLM, through <code>investigate.py</code>. Template only, tests and CI never call Gemini.
              </dd>
              <dt>Model</dt>
              <dd>
                <code>gemini-3.5-flash</code> on the Google AI Studio free tier, with <code>gemini-3.5-flash-lite</code> as a single-try fallback on the same key.
              </dd>
              <dt>Limits</dt>
              <dd>Temperature 0, JSON output, 10 requests a minute and 200 a day by default. Answers are cached on disk, so repeats cost no quota.</dd>
              <dt>Input</dt>
              <dd>
                Finding facts (IDs, package, versions, score, KEV and EPSS data) and the matched advisory text. No tools: it cannot browse, run code or change anything.
              </dd>
              <dt>Key</dt>
              <dd>Held only in the server&apos;s environment.</dd>
            </dl>
            <div>
              <h3>Grounding checks, applied to every answer before it is shown</h3>
              <ul>
                <li>every claim cites at least one piece of evidence, and every cited ID exists;</li>
                <li>CVE and GHSA identifiers must belong to this finding&apos;s record;</li>
                <li>versions must appear in the finding&apos;s structured data, compared under the ecosystem&apos;s ordering;</li>
                <li>no links, images or HTML (links come only from the evidence list);</li>
                <li>the recommended fix is replaced with the planner&apos;s before checking, so the model cannot change it.</li>
              </ul>
              <p style={{ marginTop: 12 }}>
                A failing answer gets one retry with the problems listed. If it fails again, or the service is unavailable, a template built from the same evidence is
                shown with the reason. <b>Known gap:</b> a plausible but false claim that cites real evidence can pass, which is why the fix comes from code and accepting
                risk needs a human approver.
              </p>
            </div>
          </div>
        </div>
      </Section>

      <Section id="retrieval" title="Evidence retrieval" desc="The advisory library behind the evidence panel: 21,439 advisories split into 78,117 searchable passages (PyPI and Maven).">
        <div className="panel stack-sm">
          <h3>Finds the right advisory in the top 10 (recall@10)</h3>
          <Bars
            rows={[
              { label: "Meaning search, same package", value: 0.933, display: "0.933" },
              { label: "Combined, same package", value: 0.917, display: "0.917" },
              { label: "Keyword search, same package", value: 0.857, display: "0.857" },
              { label: "Meaning search, whole library", value: 0.837, display: "0.837" },
              { label: "Keyword search, whole library", value: 0.233, display: "0.233" },
            ]}
            max={1}
          />
        </div>
        <p style={{ marginTop: 20 }}>
          Each advisory is split into passages (the summary, then the details at their headings) and stored twice: as a full-text index and as a 384-number meaning
          vector from <code>all-MiniLM-L6-v2</code>, searched with pgvector. Filtering to the finding&apos;s package first gave the best results. The evidence panel
          itself ranks nothing: it shows exactly the advisories that matched. npm and Go advisories are matched but not yet in the library, so their evidence reads
          &quot;not in the local library&quot;.
        </p>
      </Section>

      <Section id="audit" title="Audit & reproducibility" desc="The same inputs always give the same output, and every change is recorded with who made it and when.">
        <div className="grid-3">
          {[
            ["Append-only", "The database refuses edits and deletes on the audit log and ticket history."],
            ["Pinned inputs", "Each scan stores the SBOM fingerprint, feed snapshot hashes and scoring policy version."],
            ["Recorded AI use", "Each explanation logs its mode, model, prompt fingerprint, cited evidence and any rejected attempts."],
          ].map(([t, d]) => (
            <div key={t} className="stack-sm">
              <VerifiedTag text={t} />
              <p style={{ margin: 0 }}>{d}</p>
            </div>
          ))}
        </div>
        <p style={{ marginTop: 20 }}>
          Recorded actions: <code>scan.created</code>, <code>ticket.created</code>, <code>ticket.transition</code> and <code>investigation.created</code>. A clean clone,
          re-run on fresh feeds, reproduced the same 140 demo findings (10 P0) and the same upgrade plan. See the <Link href="/audit">audit log</Link>.
        </p>
      </Section>

      {/* 3 · Evidence and limits */}
      <Section id="research" title="Research: forecasting KEV additions" desc="An experiment to predict which vulnerabilities CISA will add to KEV. The result was inconclusive, so it is not used in the product.">
        <div className="grid-2">
          <div className="panel stack-sm">
            <h3>Average precision, 90-day window</h3>
            <Bars
              neutral
              rows={[
                { label: "Logistic regression", value: 0.0125, display: "0.0125" },
                { label: "EPSS alone", value: 0.0057, display: "0.0057" },
                { label: "Gradient boosting", value: 0.0012, display: "0.0012" },
              ]}
            />
          </div>
          <div className="panel stack-sm">
            <h3>Average precision, 30-day window</h3>
            <Bars
              neutral
              rows={[
                { label: "Logistic regression", value: 0.013, display: "0.0130" },
                { label: "EPSS alone", value: 0.008, display: "0.0080" },
                { label: "Gradient boosting", value: 0.0005, display: "0.0005" },
              ]}
            />
          </div>
        </div>
        <p style={{ marginTop: 20 }}>
          Models used only data available at each prediction date (quarterly from July 2022) and were tested from January 2025, with tests proving no future data leaks
          in. Random guessing scores about 0.0001. The simple model leads on average, but its 95% confidence interval against EPSS crosses zero and it won only 4 of 7
          test dates, so the lead is not reliable. Most vulnerabilities had a low EPSS before joining KEV, which suggests EPSS reacts to exploitation more than it
          predicts it; this is one reason KEV membership, not EPSS, triggers the P0 override.
        </p>
      </Section>

      <Section id="limits" title="Limitations" desc="What Watch_Dawgs does not do, so results are not over-read.">
        <ul>
          <li>Presence is not reachability: risk is overstated for code that is never called.</li>
          <li>Only PyPI, npm, Maven and Go packages are matched; operating-system packages and vendor products are not covered.</li>
          <li>Demo application context (criticality, exposure, team) is synthetic.</li>
          <li>Identity is a selected profile, not authenticated sign-in.</li>
          <li>AI explanations can be unavailable on the free tier; the template is then shown.</li>
        </ul>
      </Section>

      <Section id="glossary" title="Glossary" desc="Terms used across the product.">
        <div className="glossary">
          {GLOSSARY.map(([t, d]) => (
            <div key={t}>
              <b>{t}</b>
              {d}
            </div>
          ))}
        </div>
      </Section>
    </>
  );
}
