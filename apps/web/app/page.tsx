"use client";

import Link from "next/link";
import { Icon } from "@/components/ui";

export default function Home() {
  return (
    <section className="hero" aria-labelledby="hero-h">
      <HeroArt side="left" />
      <HeroArt side="right" />
      <div className="hero-inner">
        <h1 id="hero-h">
          Fix the vulnerable dependencies that matter <em>first</em>.
        </h1>
        <p className="lede">Watch_Dawgs ranks the known vulnerabilities in your software by real-world risk, then tracks every fix to a verified re-scan.</p>
        <div className="row" style={{ justifyContent: "center" }}>
          <Link href="/overview" className="btn lg">
            Get started <Icon name="arrow" size={16} />
          </Link>
          <Link href="/about" className="btn lg ghost">
            Data & methodology
          </Link>
        </div>
      </div>
    </section>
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
