// Rebuilds every image in the README from the project's own scans, reports and screenshots.
//   node docs/readme/build.mjs            everything (Chrome and ffmpeg installed; CHROME overrides the browser path)
//   node docs/readme/build.mjs banner     one part only: banner | results | strips | icons | shots | videos
// The inputs are git-ignored, so make them first:
//   out/eval/nodejs-goof.json    watch-dawgs scan samples/real_test_samples/github-snyk-labs_nodejs-goof.spdx.json --json <file>
//   out/eval/claims-summary.json   watch-dawgs eval claims out/eval/claims_review.csv --out <file>
//   out/demo-report.json, other out/eval files   the commands in docs/evaluation.md
//   apps/web/video/shots, out/video     the local film tooling
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const OUT = fileURLToPath(new URL(".", import.meta.url)), ROOT = join(OUT, "../..");
const TMP = mkdtempSync(join(tmpdir(), "watch-dawgs-readme-"));
const CHROME = process.env.CHROME || "C:/Program Files/Google/Chrome/Application/chrome.exe";
const json = (p) => JSON.parse(readFileSync(join(ROOT, p), "utf8"));
const ffmpeg = (...a) => execFileSync("ffmpeg", ["-v", "error", "-y", ...a], { stdio: "inherit" });
const check = (ok, message) => { if (!ok) throw new Error(message); };

const BAND = { P0: "#dc3c3d", P1: "#f18a59", P2: "#fbb315", P3: "#8a94a6" }, ACCENT = "#04d175"; // apps/web/app/globals.css
const byRisk = (report) => [...report.findings].sort((a, b) => b.score.risk - a.score.risk);

// ---------- HTML to WebP through headless Chrome, at 2x ----------
const HEAD = `<!doctype html><meta charset="utf-8"><style>
  * { box-sizing: border-box; margin: 0 } body { background: #0a0b0b; color: #ececea; overflow: hidden; -webkit-font-smoothing: antialiased; font: 400 16px/1.45 "Segoe UI", sans-serif }
  h1, h2, .big { font-family: Bahnschrift, "Segoe UI", sans-serif; font-weight: 600; letter-spacing: -.015em }
  .mono { font-family: "Cascadia Code", Consolas, monospace } .dim { color: #a3a6ab }</style>`;
function render(name, width, height, html) {
  const page = join(TMP, name + ".html"), png = join(TMP, name + ".png");
  writeFileSync(page, HEAD + html);
  execFileSync(CHROME, ["--headless=new", "--hide-scrollbars", `--window-size=${width},${height}`, "--force-device-scale-factor=2",
    "--virtual-time-budget=3000", `--user-data-dir=${join(TMP, "chrome-" + name)}`, `--screenshot=${png}`, pathToFileURL(page).href], { stdio: "ignore" });
  ffmpeg("-i", png, "-c:v", "libwebp", "-quality", "92", join(OUT, name + ".webp"));
}

// ---------- Banner: every known vulnerability in one real app, the highest priority in the centre ----------
function banner() {
  const report = json("out/eval/nodejs-goof.json"), found = byRisk(report), top = found[0], { cvss } = top.score.inputs;
  const worse = found.filter((f) => f.score.inputs.cvss > cvss).length, plan = report.plans.find((p) => p.package === top.package);
  check(found.filter((f) => f.kev).length === 1 && top.kev && report.stats.by_band.P0 === 1, "the banner says one finding is known to be exploited, and it is the only P0");
  const CX = 756, CY = 280, STEP = 13.4;
  const dots = found.map((f, n) => {
    const r = n ? STEP * Math.sqrt(n + 9) : 0, a = n * Math.PI * (3 - Math.sqrt(5)), { band, risk } = f.score;
    const size = n ? 2.2 + (risk / 67) * 7.2 : 15, alpha = band === "P3" ? 0.22 + (risk / 40) * 0.5 : 1;
    return `<circle cx="${(CX + r * Math.cos(a)).toFixed(1)}" cy="${(CY + r * Math.sin(a)).toFixed(1)}" r="${size.toFixed(1)}" fill="${BAND[band]}" fill-opacity="${alpha.toFixed(2)}"/>`;
  });
  const corner = (sx, sy) => `<path d="M${CX + sx * 24} ${CY + sy * 13}v${sy * 11}h${-sx * 11}"/>`;
  const logo = readFileSync(join(ROOT, "apps/web/public/logo.png")).toString("base64");
  render("banner", 1280, 560, `<style>
    svg { position: absolute; inset: 0 } .name { position: absolute; left: 54px; top: 44px; display: flex; gap: 12px; align-items: center; font-size: 25px } .name img { width: 38px; filter: invert(1) }
    h1 { position: absolute; left: 54px; top: 160px; font-size: 59px; line-height: 1.04 }
    .key { position: absolute; left: 56px; bottom: 44px; width: 352px; font-size: 15px }
    .call { position: absolute; left: 1024px; top: 280px; width: 212px; padding-top: 16px; font-size: 15px; line-height: 1.42 } .call .id { position: absolute; top: -36px; font-size: 18px; font-weight: 600; white-space: nowrap }
    .call p + p { margin-top: 10px } .call b { font-weight: 600 } .up { color: #2fe08f }</style>
    <svg width="1280" height="560"><defs><radialGradient id="glow"><stop offset="0" stop-color="${BAND.P0}" stop-opacity=".55"/><stop offset="1" stop-color="${BAND.P0}" stop-opacity="0"/></radialGradient></defs>
      <circle cx="${CX}" cy="${CY}" r="78" fill="url(#glow)"/>${dots.join("")}
      <g fill="none" stroke="#ececea" stroke-width="1.5"><path d="M${CX + 24} ${CY}H1236"/>${corner(1, 1)}${corner(1, -1)}${corner(-1, 1)}${corner(-1, -1)}</g></svg>
    <div class="name big"><img src="data:image/png;base64,${logo}">Watch_Dawgs</div>
    <h1>${found.length} known<br>vulnerabilities.<br>Fix this one first.</h1>
    <p class="key dim">Each dot is a vulnerability in nodejs-goof, a deliberately vulnerable app with ${report.stats.components} packages. Closer to the centre is more urgent.</p>
    <div class="call"><div class="id mono">${top.vuln_group}</div>
      <p class="mono">${top.package} ${top.version} → <span class="up">${plan.target}</span></p>
      <p><b>The only one on CISA’s list of exploited vulnerabilities.</b></p><p class="dim">By CVSS severity alone, ${worse} others would come before it.</p></div>`);
}

// ---------- Results: what was measured, with the losing options and the failed experiment ----------
function results() {
  const match = json("out/eval/matcher-sample-2000.json"), m = match.excluding_snapshot_drift, find = json("out/eval/retrieval.json");
  const hit = (mode, scope) => find.title_to_details[`${mode}/${scope}`]["r@10"], red = json("out/eval/agent-live-rerun.json").redteam;
  const [low, high] = json("out/eval/ml-h90.json").summary.logreg.vs_epss.mean_ap_diff_ci95;
  const llm = json("out/eval/claims-summary.json").by_mode.llm;
  check(low < 0 && high > 0, "the chart says the forecast did not beat EPSS");
  const bar = (label, v, ours) => `<div class="b"><span>${label}</span><i><u style="width:${v * 100}%" class="${ours ? "o" : ""}"></u></i><b>${v.toFixed(3)}</b></div>`;
  const tile = (value, text) => `<div><div class="big">${value}</div><p class="dim">${text}</p></div>`;
  render("results", 1280, 560, `<style>
    body { padding: 44px 54px } .two { display: grid; grid-template-columns: 1fr 1fr; gap: 72px } h2 { font-size: 26px } h2 + p { margin: 3px 0 22px }
    .b { display: grid; grid-template-columns: 168px 1fr 54px; gap: 14px; align-items: center; height: 31px; font-size: 16px } .b i { height: 14px; background: #1b1d1f; border-radius: 0 4px 4px 0 }
    .b u { display: block; height: 14px; background: #6b7078; border-radius: 0 4px 4px 0 } .b u.o { background: ${ACCENT} } .b b { font-weight: 600; font-variant-numeric: tabular-nums; text-align: right }
    h3 { font-size: 16px; font-weight: 600; margin: 14px 0 4px } h2 + p + h3 { margin-top: 0 }
    .tiles { display: grid; grid-template-columns: repeat(3, 1fr); gap: 40px; margin-top: 34px; padding-top: 28px; border-top: 1px solid #26282b } .tiles .big { font-size: 38px; line-height: 1.1 } .tiles p { font-size: 15px; margin-top: 6px }
    .note { margin-top: 18px; font-size: 15px }</style>
    <div class="two"><section><h2>Finds what OSV.dev finds</h2><p class="dim">${match.queries.toLocaleString("en")} package versions at range edges. Higher is better.</p>
      <h3>Precision: alerts that are right</h3>${bar("Maven", m.Maven.precision, 1)}${bar("PyPI", m.PyPI.precision, 1)}
      <h3>Recall: known vulnerabilities found</h3>${bar("Maven", m.Maven.recall, 1)}${bar("PyPI", m.PyPI.recall, 1)}
      <p class="note dim">The PyPI misses have versions that break PEP 440. The matcher refuses to guess and reports them.</p></section>
    <section><h2>Finds the right advisory</h2><p class="dim">Share of ${find.title_queries} searches with the answer in the top 10. Higher is better.</p>
      <h3>Within the package</h3>${bar("Vector (used)", hit("vector", "package"), 1)}${bar("Hybrid", hit("hybrid", "package"))}${bar("Postgres full text", hit("fts", "package"))}
      <h3>Across every advisory</h3>${bar("Vector (used)", hit("vector", "corpus"), 1)}${bar("Hybrid", hit("hybrid", "corpus"))}${bar("Postgres full text", hit("fts", "corpus"))}</section></div>
    <div class="tiles">${tile(`${red.attack_success} of ${red.cases}`, "prompt injections planted in advisories reached a report")}
      ${tile(`${llm.supported} of ${llm.labelled}`, "AI claims backed by their evidence, labelled by other AI models and spot-checked by hand")}
      ${tile("Not shipped", "Our model to forecast exploited CVEs did not reliably beat EPSS, so the product leaves it out")}</div>`);
}

// ---------- Section strips: the demo scan's findings by risk; each strip applies more of the upgrade plan ----------
function strips() {
  const report = json("out/demo-report.json"), found = byRisk(report);
  for (const applied of [0, 1, 2, 3, 4, report.plans.length]) {
    const cleared = new Set(report.plans.slice(0, applied).flatMap((p) => p.clears.map((id) => `${p.package}@${p.current} ${id}`)));
    const cells = found.map((f, n) => `<rect x="${(n >> 1) * 20 + 1}" y="${(n % 2) * 20 + 1}" width="18" height="18" rx="4" fill="${cleared.has(`${f.package}@${f.version} ${f.vuln_group}`) ? ACCENT : BAND[f.score.band]}"/>`);
    writeFileSync(join(OUT, `strip-${applied}.svg`), `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${Math.ceil(found.length / 2) * 20} 40">${cells.join("")}</svg>\n`);
    console.log(`  strip-${applied}: ${cleared.size} of ${found.length} cleared`);
  }
}

// ---------- Icons: the web app's 24 px set, in a green that reads on white and on GitHub's dark page ----------
function icons() {
  mkdirSync(join(OUT, "icons"), { recursive: true });
  const set = {
    pile: "M4 6h16M4 10h16M4 14h16M4 18h16",
    severity: "M4 17a8.5 8.5 0 1 1 16 0M12 15l4-5.5M12 15h.01",
    trap: "M5 19V9a5 5 0 0 1 10 0v7m-4-4 4 4 4-4M5 19h.01",
    match: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM20 20l-4-4M8 11l2 2 4-4",
    rank: "M4 6h16M4 12h10M4 18h5",
    plan: "M12 3 3 8l9 5 9-5-9-5zM3 13l9 5 9-5M3 17.5l9 5 9-5",
    approve: "M9.5 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM2.5 20.5a7 7 0 0 1 11-5.7M15 18.5l2.5 2.5 4.5-5",
    verify: "M12 3 4.5 6v6c0 4.5 3.2 7.8 7.5 9 4.3-1.2 7.5-4.5 7.5-9V6zM9 12l2 2 4-4",
    explain: "M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8zM19 17l.7 1.8 1.8.7-1.8.7L19 22l-.7-1.8-1.8-.7 1.8-.7z",
  };
  for (const [name, d] of Object.entries(set)) writeFileSync(join(OUT, "icons", name + ".svg"),
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#0a9f5c" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="${d}"/></svg>\n`);
}

// ---------- Screenshots: 16:10 crops of the 4K captures ----------
function shots() {
  for (const [name, src, crop] of [["findings", "findings-p0", "2490:1556:750:590"], ["score", "finding-full", "2490:1556:750:850"],
    ["plan", "plans-full", "2490:1556:750:790"], ["explain", "finding-ai-full", "2520:1575:732:2745"]])
    ffmpeg("-i", join(ROOT, `apps/web/video/shots/${src}.png`), "-vf", `crop=${crop},scale=1600:1000:flags=lanczos`, "-c:v", "libwebp", "-quality", "88", join(OUT, `shot-${name}.webp`));
}

// ---------- Videos for the README's inline players: under 10 MB, GitHub's free attachment limit; written to out/video ----------
// GitHub plays only videos attached on github.com: drag each file into a comment box and put its URL in the README.
function videos() {
  const dir = join(ROOT, "out/video");
  for (const [name, rate, fps, cover] of [["promo", "1980k", 60, 7], ["walkthrough", "660k", 30, 71]]) {
    // Both films open on black, so frame 0 is swapped for a cover: it is what an idle player shows.
    const src = join(dir, `watch_dawgs_${name}.mp4`);
    const v = ["-i", src, "-ss", String(cover), "-i", src, "-filter_complex",
      `[1:v]fps=${fps},trim=end_frame=1,setpts=PTS-STARTPTS[c];[0:v]fps=${fps},hqdn3d=1:1:3:3[m];[m][c]overlay=enable='eq(n,0)'[v]`,
      "-map", "[v]", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-b:v", rate, "-passlogfile", join(TMP, name)];
    ffmpeg(...v, "-preset", "medium", "-pass", "1", "-an", "-f", "null", "-");
    ffmpeg(...v, "-map", "0:a", "-preset", "slow", "-pass", "2", "-c:a", "aac", "-b:a", "96k", "-movflags", "+faststart", join(dir, `readme_${name}.mp4`));
  }
}

const parts = { banner, results, strips, icons, shots, videos }, only = process.argv[2];
if (only && !parts[only]) throw new Error(`unknown part "${only}": use ${Object.keys(parts).join(" | ")}`);
for (const [name, run] of Object.entries(parts)) if (!only || only === name) { run(); console.log("built", name); }
