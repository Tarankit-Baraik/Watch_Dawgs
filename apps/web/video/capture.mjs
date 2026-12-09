// Captures the real UI for the launch video, plus the page position of the parts the video zooms into.
// Needs the web app on :3000 (proxying an API with demo data).
// Usage: node video/capture.mjs [scale] [shot-group ...]   scale 2 = 3840x2160 PNGs so zoom-ins stay sharp.
// The upload group scans a new application, so re-running it reports "0 new" instead of "140 new".
import { chromium } from "@playwright/test";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const here = path.dirname(fileURLToPath(import.meta.url));
const out = path.join(here, "shots");
const [scaleArg, ...only] = process.argv.slice(2);
const scale = Number(scaleArg ?? 2);
const base = "http://localhost:3000";
const sbom = path.resolve(here, "../../../samples/demo-sbom-live.cdx.json");
const boxFile = path.join(out, "boxes.json");
mkdirSync(out, { recursive: true });
const boxes = existsSync(boxFile) ? JSON.parse(readFileSync(boxFile, "utf8")) : {};

const browser = await chromium.launch({ channel: "chrome" });
const ctx = await browser.newContext({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: scale, colorScheme: "dark", reducedMotion: "reduce" });
await ctx.addInitScript(() => {
  localStorage.setItem("watch-dawgs-actor", "approver1");
  localStorage.setItem("watch-dawgs-theme", "dark");
});
const page = await ctx.newPage();

async function open(url, ready = "h1") {
  await page.goto(base + url, { waitUntil: "networkidle" });
  await page.addStyleTag({ content: "nextjs-portal{display:none!important} *{caret-color:transparent!important}" });
  await page.locator(ready).first().waitFor();
  await page.waitForTimeout(600);
}
async function shot(name, full = false) {
  await page.mouse.move(1919, 1079);
  await page.screenshot({ path: path.join(out, `${name}.png`), fullPage: full });
  // CSS-pixel boxes in page coordinates: every titled section, the page header, the first table, plus named extras.
  boxes[name] = await page.evaluate(() => {
    const r = (el) => {
      const b = el.getBoundingClientRect();
      return [Math.round(b.x), Math.round(b.y + scrollY), Math.round(b.width), Math.round(b.height)];
    };
    const o = {};
    for (const s of document.querySelectorAll("section.section")) o[s.querySelector("h2")?.textContent ?? "?"] = r(s);
    const pick = { intro: "header.intro", h1: "h1", table: "table", stats: ".stats", drop: ".drop", success: ".success", formula: ".formula", flow: "nav.flow, .flow", form: "form.upload" };
    for (const [k, sel] of Object.entries(pick)) {
      const el = document.querySelector(sel);
      if (el) o[k] = r(el);
    }
    // click targets for the walkthrough cursor: first control per label, table rows, tickets, stat tiles
    for (const el of document.querySelectorAll("main button, main a.btn, main a.tag, main select, main .seg button, main .tabs a, main .tabs button")) {
      const k = "b:" + (el.textContent || el.getAttribute("aria-label") || "").trim().replace(/\s+/g, " ").slice(0, 32);
      if (!(k in o) && el.getBoundingClientRect().width) o[k] = r(el);
    }
    document.querySelectorAll("tbody tr").forEach((el, i) => i < 12 && (o["tr" + i] = r(el)));
    document.querySelectorAll("li.ticket").forEach((el, i) => i < 6 && (o["tk" + i] = r(el)));
    document.querySelectorAll(".stats > *").forEach((el, i) => (o["stat" + i] = r(el)));
    o.page = [0, 0, document.documentElement.scrollWidth, document.documentElement.scrollHeight];
    return o;
  });
  console.log(name);
}
const want = (g) => !only.length || only.includes(g);

if (want("home")) {
  await open("/");
  await shot("home");
}
if (want("overview")) {
  await open("/overview", "table");
  await shot("overview");
  await shot("overview-full", true);
}
if (want("upload")) {
  await open("/upload");
  await page.setInputFiles('input[type="file"]', sbom);
  await page.getByLabel("Application name").fill("mobile-api");
  await page.getByLabel("Owning team").fill("mobile");
  await shot("upload-filled");
  await page.getByRole("button", { name: "Upload and scan" }).click();
  await page.getByText(/Scan #\d+ of mobile-api complete/).waitFor({ timeout: 120_000 });
  await page.waitForTimeout(400);
  await shot("upload-done");
}
if (want("findings")) {
  await open("/findings", "tbody a.mono");
  await shot("findings");
  await open("/findings?priority=P0", "tbody a.mono");
  await shot("findings-p0");
}
if (want("finding")) {
  await open("/findings/141", "h1.mono");
  await page.waitForLoadState("networkidle");
  await shot("finding");
  await shot("finding-full", true);
  // Answers are cached on disk, so this normally replays the stored Gemini answer instead of calling the API.
  const done = page.waitForResponse((r) => r.url().includes("/investigate"), { timeout: 240_000 });
  await page.getByRole("button", { name: "Explain with AI" }).click();
  await done;
  await page.getByText(/AI-generated|Template · no AI/).first().waitFor();
  await page.waitForTimeout(800);
  await shot("finding-ai-full", true);
}
if (want("plans")) {
  await open("/plans/2", "table");
  await shot("plans");
  await shot("plans-full", true);
}
if (want("tickets")) {
  await open("/tickets", "h1");
  await page.waitForLoadState("networkidle");
  await shot("tickets");
  await shot("tickets-full", true);
}
if (want("audit")) {
  await open("/audit", "table");
  await shot("audit");
}
if (want("about")) {
  await open("/about", "h1");
  await shot("about");
  await shot("about-full", true);
}

writeFileSync(boxFile, JSON.stringify(boxes, null, 1));
await browser.close();
