"use client";

import Link from "next/link";
import { Icon, Reveal } from "@/components/ui";

const FEATURES = [
  ["Precise version matching", "OSV ranges, each ecosystem's own version rules."],
  ["Explainable risk score", "One published formula, every input shown."],
  ["Upgrade plans", "The smallest upgrade clearing every advisory."],
  ["Two-person approval", "Fixes and accepted risk need a reviewer."],
  ["Evidence-bound AI", "Must cite sources, or the answer is withheld."],
  ["Append-only audit trail", "Every scan, change and explanation, kept."],
];

const JOURNEY = [
  { title: "Upload an SBOM", text: "CycloneDX or CSV, with exposure and criticality.", href: "/upload", page: "Upload SBOM" },
  { title: "Review ranked findings", text: "Every matched vulnerability, ordered by risk.", href: "/findings", page: "Findings" },
  { title: "Investigate a finding", text: "Score breakdown, evidence, optional AI.", href: "/findings", page: "Findings" },
  { title: "Choose the upgrades", text: "See which findings each upgrade clears.", href: "/plans", page: "Upgrade plans" },
  { title: "Raise a ticket", text: "One tracked fix with a deadline.", href: "/tickets", page: "Tickets" },
  { title: "Get approval", text: "A second person signs off.", href: "/tickets", page: "Tickets" },
  { title: "Verify with a re-scan", text: "A fresh SBOM proves the fix.", href: "/upload", page: "Upload SBOM" },
  { title: "Check the record", text: "Who did what, when, and why.", href: "/audit", page: "Audit log" },
];

const PROOF = [
  ["1.000", "Matching precision vs OSV.dev"],
  ["4", "Ecosystems: PyPI, npm, Maven, Go"],
  ["0 / 6", "Injected AI attacks that got through"],
  ["v1", "Versioned scoring policy"],
];

export default function Home() {
  return (
    <>
      <section className="hero" aria-labelledby="hero-h">
        <HeroArt side="left" />
        <HeroArt side="right" />
        <div className="hero-inner">
          <h1 id="hero-h">
            Fix the vulnerable dependencies that matter <em>first</em>.
          </h1>
          <p className="lede">Watch_Dawgs ranks the known vulnerabilities in your software by real-world risk, then tracks every fix to a verified re-scan.</p>
          <Link href="/overview" className="btn lg">
            Get started <Icon name="arrow" size={16} />
          </Link>
        </div>
        <a href="#workflow" className="scroll-cue" aria-label="Scroll to the workflow">
          <Icon name="down" size={20} />
        </a>
      </section>

      <div className="home-2" id="workflow">
        <Reveal>
          <div className="home-head">
            <span className="kicker">Workflow</span>
            <h2>Eight steps, one trail</h2>
          </div>
          <ol className="journey">
            {JOURNEY.map((s, i) => (
              <li key={s.title}>
                <span className="n">{String(i + 1).padStart(2, "0")}</span>
                <b>{s.title}</b>
                <span className="text">{s.text}</span>
                <Link href={s.href} className="go" aria-label={`Open ${s.page}`} title={`Open ${s.page}`}>
                  <Icon name="arrow" size={16} />
                </Link>
              </li>
            ))}
          </ol>
        </Reveal>

        <Reveal>
          <div className="home-head">
            <span className="kicker">Capabilities</span>
            <h2>From inventory to verified fix</h2>
          </div>
          <ul className="checklist">
            {FEATURES.map(([t, d]) => (
              <li key={t}>
                <Icon name="check" size={18} />
                <b>{t}</b>
                {d}
              </li>
            ))}
          </ul>
        </Reveal>

        <Reveal>
          <div className="proof">
            {PROOF.map(([v, t]) => (
              <div key={t}>
                <b>{v}</b>
                <span>{t}</span>
              </div>
            ))}
          </div>
          <Link href="/about" className="proof-link">
            How these were measured: Data & methodology <Icon name="arrow" size={14} />
          </Link>
        </Reveal>
      </div>
    </>
  );
}

/** Decorative pixel field: severity squares (left) resolving into fixed, accent dots (right). */
function HeroArt({ side }: { side: "left" | "right" }) {
  const cols = 22;
  const rows = 15;
  const s = 22;
  const cells = [];
  for (let x = 0; x < cols; x++)
    for (let y = 0; y < rows; y++) {
      const n = (((x * 73856093) ^ (y * 19349663)) >>> 0) % 997 / 997; // integer hash: identical on server and client
      const height = rows * (1 - x / cols) ** 1.5;
      const up = rows - 1 - y;
      if (up > height + n * 3 - 1.5) continue;
      const edge = up > height - 1.5;
      const cx = (side === "left" ? x : cols - 1 - x) * s;
      const op = edge ? 0.3 : Math.round(45 + 55 * n) / 100;
      if (side === "left") {
        const fill = n < 0.1 ? "var(--p0)" : n < 0.22 ? "var(--p1)" : n < 0.34 ? "var(--p2)" : "var(--panel-3)";
        cells.push(<rect key={`${x}-${y}`} x={cx + 2} y={y * s + 2} width={s - 4} height={s - 4} rx={3} fill={fill} opacity={op} />);
      } else {
        cells.push(<circle key={`${x}-${y}`} cx={cx + s / 2} cy={y * s + s / 2} r={s / 2 - 2.5} fill={n < 0.62 ? "var(--accent)" : "var(--panel-3)"} opacity={op} />);
      }
    }
  return (
    <svg className={`hero-art ${side}`} viewBox={`0 0 ${cols * s} ${rows * s}`} aria-hidden="true">
      {cells}
    </svg>
  );
}
