"use client";

import Link from "next/link";
import { AiTag, BandBadge, Bars, Flow, Icon, Notice, PageIntro, Section, VerifiedTag } from "@/components/ui";
import { BAND_INFO, BANDS } from "@/lib/api";

const GLOSSARY: [string, string][] = [
  ["SBOM", "Software bill of materials: the list of every package (and version) an application is built from."],
  ["CycloneDX", "A standard JSON format for SBOMs. Watch_Dawgs reads CycloneDX JSON or a simple CSV."],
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

const PRINCIPLES = [
  { icon: "flow", title: "Explainable and reproducible", text: "The same inputs always produce the same ranking. Every score shows its formula, inputs and assumptions." },
  { icon: "shield", title: "Presence is not exploitability", text: "A finding means a vulnerable version is installed. Whether your code reaches it is not assessed." },
  { icon: "sparkle", title: "AI is labelled, facts are verified", text: "AI text is marked in violet and checked against evidence. Facts from structured data carry a green check." },
];

export default function About() {
  return (
    <>
      <PageIntro
        title="Data & methodology"
        lede="How Watch_Dawgs reaches every number it shows: the data it uses, the rules it applies, how well they were measured, and where they stop."
      />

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

      <Section id="how" title="How it works" desc="Deterministic code decides what matches, what ranks first and which version fixes it. The AI only explains, and only on request.">
        <div className="panel stack">
          <Flow
            label="Scan pipeline"
            steps={[
              { label: "SBOM", sub: "CycloneDX or CSV" },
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
          The backend is a Python service (FastAPI) over PostgreSQL 16 with the pgvector extension. This web app talks only to its own server, which forwards{" "}
          <code>/api</code> requests to the backend, so the backend is never exposed to the browser.
        </p>
        <ul>
          <li>
            <code>sbom.py</code> reads uploads and enforces limits (20 MB, 50,000 components, valid package URLs).
          </li>
          <li>
            <code>osv.py</code> and <code>versions.py</code> walk advisory ranges using each ecosystem&apos;s version rules and group aliases (CVE, GHSA) into one finding.
          </li>
          <li>
            <code>scoring.py</code> applies the versioned policy file <code>scoring_v1.toml</code>; <code>planner.py</code> picks upgrades.
          </li>
          <li>
            <code>workflow.py</code> holds the ticket state machine, role checks, deadlines and the audit log.
          </li>
          <li>
            <code>retrieval.py</code>, <code>investigate.py</code> and <code>llm.py</code> build the evidence pack, check AI answers and call Gemini.
          </li>
        </ul>
      </Section>

      <Section id="pages" title="Where each page fits" desc="Four pages carry work from an uploaded inventory to a proven fix.">
        <div className="grid-2">
          <div>
            <h3>
              <Link href="/upload">Upload SBOM</Link>
            </h3>
            <p>
              Applications enter Watch_Dawgs here. Whoever owns a build supplies its dependency list, either CycloneDX 1.4+ JSON with a package URL per component or a
              CSV with the header <code>app, owner_team, package, version, ecosystem, scope</code>, plus two facts only they know: how exposed the service is and how
              much a breach would hurt. Those two facts are why the same package can rank P0 in one application and P3 in another. Uploading an application again
              reconciles its findings instead of duplicating them.
            </p>
          </div>
          <div>
            <h3>
              <Link href="/plans">Upgrade plans</Link>
            </h3>
            <p>
              Fixing findings one at a time wastes effort when a single upgrade clears ten of them. For engineers planning a release, this page proposes one target
              version per affected package, re-checks it against every known advisory, and sorts the upgrades by the risk they remove.
            </p>
          </div>
          <div>
            <h3>
              <Link href="/tickets">Tickets</Link>
            </h3>
            <p>
              Every fix takes the same reviewed path, from open to verified. Analysts move work along; approvers sign off on fixes and on accepted risk, never on
              tickets they raised themselves. The band sets the deadline (P0 within 7 days, P1 30, P2 90, P3 180), and a ticket counts as verified only when a fresh
              scan no longer shows its findings.
            </p>
          </div>
          <div>
            <h3>
              <Link href="/audit">Audit log</Link>
            </h3>
            <p>
              When someone later asks who accepted a risk or why a score changed, the answer is here. Each scan, ticket move and AI explanation is written in the same
              database transaction as the change itself, and no entry can be edited or deleted. Auditors and security leads filter it by person, action or record.
            </p>
          </div>
        </div>
      </Section>

      <Section id="finding" title="What a finding means" desc="A finding says a vulnerable version is present. It does not say the vulnerability can be exploited in your application.">
        <Notice icon="shield">
          <b>Presence, not reachability.</b> Watch_Dawgs checks whether an installed version falls inside an advisory&apos;s affected range. It does not analyse your code
          to see whether the vulnerable function is ever called, so some findings will matter less than their score suggests.
        </Notice>
        <p style={{ marginTop: 16 }}>
          A finding is identified by its application, ecosystem, package and <i>vulnerability group</i>: all IDs that describe the same problem (for example a CVE and
          its GHSA alias) are merged, so one problem never appears twice. Version is an attribute: upgrading to a version that is still affected keeps the same
          finding open.
        </p>
        <p>
          Each new scan of an application <b>reconciles</b> its findings: new ones are added, ones no longer present are marked resolved, and resolved ones that come
          back are reopened. This is what makes &quot;Verified&quot; on a ticket meaningful.
        </p>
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
        <p style={{ marginTop: 20 }}>
          Feeds are downloaded over HTTPS only, validated, and stored under content-addressed file names. Existing snapshots are never modified, so any past scan can
          be reproduced exactly. Snapshot ages appear on the <Link href="/overview">Overview</Link>.
        </p>
        <p>
          When CVSS is missing from NVD, Watch_Dawgs computes it from the advisory&apos;s CVSS v3 vector, then falls back to the GitHub severity label (Critical 9.5, High
          8.0, Moderate 5.5, Low 2.0), and finally to a policy default of 5.0. Each fallback is recorded on the finding.
        </p>
      </Section>

      <Section id="matching" title="Version matching" desc="Each ecosystem orders versions differently. Watch_Dawgs uses the right rules for each, and was checked against OSV.dev's own answers.">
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
          No false positives were found. All missed PyPI matches are legacy versions that are not valid PEP 440 (such as <code>essex-rc2</code>) or advisories that changed
          after the snapshot. Watch_Dawgs refuses to guess the order of invalid versions and reports them as &quot;unevaluated ranges&quot; on the scan instead.
        </p>
        <p>
          Advisory free text is treated as untrusted. Package names, identifiers and versions are only ever taken from the structured advisory fields and compared
          under the ecosystem&apos;s ordering.
        </p>
      </Section>

      <Section id="scoring" title="Risk scoring" desc="One published formula, no machine learning and no AI. Every input, weight and default is shown on each finding.">
        <div className="stack">
          <div className="formula">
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
            <span className="op">=</span>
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
          <div className="grid-2">
            <div>
              <h3>Worked examples</h3>
              <ul>
                <li>
                  <b>Log4Shell in a public shop:</b> CVSS 10 gives S = 1.0; on KEV gives E = 1.0; V = 0.35 + 0.65 = 1.0; criticality 1.0, internet, runtime gives C = 1.0. Risk =
                  100, so P0.
                </li>
                <li>
                  <b>A high-severity bug in an internal tool:</b> CVSS 7.5 gives S = 0.75; EPSS 0.04 gives E = √0.04 = 0.20; V = 0.2625 + 0.13 = 0.3925; criticality 0.75 ×
                  internal 0.7 × runtime 1.0 gives C = 0.525. Risk = 20.6, so P3.
                </li>
              </ul>
              <h3 style={{ marginTop: 20 }}>Missing inputs</h3>
              <p>
                Missing values use documented defaults: CVSS 5.0, EPSS 0.1, criticality 0.75, exposure internet, scope runtime. Each use is listed under
                &quot;Assumptions&quot; on the finding, so a reviewer can see when a score rests on a default.
              </p>
            </div>
            <div>
              <h3>Why the square root of EPSS?</h3>
              <p>
                Most EPSS values are tiny (well under 0.1). The square root spreads them out so that a meaningful rise in exploitation probability moves the score,
                while still capping at 1.0.
              </p>
              <h3 style={{ marginTop: 20 }}>How sensitive is the ranking?</h3>
              <p>
                Moving the severity weight by ±0.10 changed the band of 19–25% of demo findings, mostly between P2 and P3. Moving the exposure or scope multipliers by
                ±0.10 changed none. The weights are a documented judgement, not a trained model, and any change requires a new policy version and a re-score.
              </p>
            </div>
          </div>
        </div>
      </Section>

      <Section id="planner" title="Upgrade planning" desc="For each affected package, the planner recommends one target version that is re-checked against every known advisory for that package.">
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
        <p style={{ marginTop: 20 }}>
          A version that fixes one advisory can still be affected by another. The planner re-matches each candidate against every advisory for the package until the
          result is clean, or reports what remains (&quot;Partial&quot;). Packages with no published fix are listed as &quot;No fix yet&quot;. Upgrades that change the major
          version are flagged, because they may need code changes. Plans are ranked by the total risk points they remove. The recommended fix shown on a finding always
          comes from this planner, never from the AI.
        </p>
      </Section>

      <Section id="workflow" title="Tickets, approvals & deadlines" desc="Every fix follows one reviewed path. Approving needs a second person, and verification needs proof from a new scan.">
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
            <li>The ticket author can never approve their own ticket, and only the approver or admin role can approve or accept risk.</li>
            <li>Moving to Verified is refused while the latest scan still shows any of the ticket&apos;s findings.</li>
            <li>Accepted risk reopens automatically when it expires; the automatic change is logged under the actor &quot;system&quot;.</li>
            <li>False positive and Not applicable can be reopened.</li>
            <li>A ticket can group several findings from one application; its band and deadline come from the most urgent one.</li>
            <li>The selected profile is sent with each request as the acting identity. There is no sign-in; add single sign-on before any shared deployment.</li>
          </ul>
        </div>
      </Section>

      <Section
        id="ai"
        title={
          <span className="row" style={{ gap: 10 }}>
            AI explanations: where Gemini is used <AiTag text="AI" />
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
              <b>AI-generated text</b> is shown in a violet panel with a sparkle label. It is wording written by a model from the evidence it was given.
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
            <div>
              <h3>Call sites</h3>
              <p>
                The web route <code>POST /api/v1/findings/&#123;id&#125;/investigate?mode=auto</code> (the Explain with AI button) and the offline evaluation command{" "}
                <code>watch-dawgs eval agent</code>. Both go through <code>investigate.py</code> to <code>llm.py</code>, the only code that sends text to an LLM.
                &quot;Template only&quot; never calls Gemini. Tests and CI never call it.
              </p>
              <h3 style={{ marginTop: 20 }}>Model and limits</h3>
              <p>
                <code>gemini-3.5-flash</code> on the Google AI Studio free tier, with <code>gemini-3.5-flash-lite</code> as a single-try fallback on the same key.
                Temperature 0, JSON output, rate-limited (default 10 requests a minute, 200 a day), and every answer is cached on disk so repeats cost no quota. The API
                key lives only in the server&apos;s environment.
              </p>
              <h3 style={{ marginTop: 20 }}>What the model receives</h3>
              <p>
                Facts about the finding (IDs, package, versions, score, KEV and EPSS data) and the matched advisory text. It gets no tools and cannot browse, run code or
                change anything.
              </p>
            </div>
            <div>
              <h3>Grounding checks, applied to every answer before it is shown</h3>
              <ul>
                <li>every claim cites at least one piece of evidence, and every cited ID exists;</li>
                <li>CVE and GHSA identifiers must belong to this finding&apos;s record;</li>
                <li>versions must appear in the finding&apos;s structured data, compared under the ecosystem&apos;s ordering;</li>
                <li>no links, images or HTML (links come only from the evidence list);</li>
                <li>the recommended fix is always replaced with the planner&apos;s before checking, so the model cannot change it.</li>
              </ul>
              <p style={{ marginTop: 12 }}>
                A failing answer gets one retry with the problems listed. If it fails again, or the service is unavailable, a template built from the same evidence is
                shown with the reason. <b>Known gap:</b> a plausible but false claim that cites real evidence can pass these checks, which is why the fix comes from code
                and accepting risk needs a human approver.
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
          Each advisory is cut into passages (the summary, then the details split at their headings) and stored twice: as a full-text index and as a 384-number
          &quot;meaning&quot; vector from the <code>all-MiniLM-L6-v2</code> model, searched with pgvector. Limiting the search to the finding&apos;s package first
          (pre-filter) gave the best results. The evidence panel on a finding does not rank anything: it shows exactly the advisories that matched. npm and Go advisories
          are matched but not yet in the library, so their evidence shows as &quot;not in the local library&quot;.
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
          Models were trained only on data available at each prediction date (quarterly from July 2022) and tested from January 2025, with tests that prove no future
          data leaks in. The simple model looks better on average, but its 95% confidence interval against EPSS crosses zero and it won only 4 of 7 test dates, so the
          lead is not reliable. Random guessing would score about 0.0001.
        </p>
        <p>
          Main lesson: most vulnerabilities had a low EPSS before being added to KEV, which suggests EPSS reacts to exploitation more than it predicts it. This is one
          reason KEV membership, not EPSS, triggers the P0 override.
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
