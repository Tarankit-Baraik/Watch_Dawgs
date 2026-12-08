// Renders stage.html frame by frame into a silent 1080p H.264 MP4 (out/video/watch_dawgs_launch_silent.mp4); soundtrack.py adds the music.
// Usage: node video/render.mjs [fps]            full render, needs ffmpeg on PATH or in FFMPEG
//        node video/render.mjs stills 1.2,4.6   writes out/video/stills/t1.20.png ... for review
import { chromium } from "@playwright/test";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.resolve(here, "../../../out/video");
mkdirSync(path.join(outDir, "stills"), { recursive: true });

const browser = await chromium.launch({ channel: "chrome", args: ["--force-color-profile=srgb"] });
const page = await browser.newPage({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1 });
page.on("pageerror", (e) => console.error("page error:", e.message));
await page.goto(pathToFileURL(path.join(here, "stage.html")).href);
await page.evaluate(() => window.ready);
const duration = await page.evaluate(() => window.DURATION);

if (process.argv[2] === "stills") {
  for (const t of process.argv[3].split(",").map(Number)) {
    await page.evaluate((x) => window.seek(x), t);
    await page.screenshot({ path: path.join(outDir, "stills", `t${t.toFixed(2)}.png`) });
  }
} else {
  const fps = Number(process.argv[2] ?? 60);
  const file = path.join(outDir, "watch_dawgs_launch_silent.mp4");
  const ff = spawn(process.env.FFMPEG ?? "ffmpeg", [
    "-y", "-loglevel", "error", "-f", "image2pipe", "-framerate", String(fps), "-c:v", "mjpeg", "-i", "-",
    "-vf", "scale=out_color_matrix=bt709:out_range=tv,format=yuv420p",
    "-c:v", "libx264", "-preset", "slow", "-crf", "18", "-profile:v", "high",
    "-colorspace", "bt709", "-color_primaries", "bt709", "-color_trc", "bt709", "-movflags", "+faststart", file,
  ], { stdio: ["pipe", "inherit", "inherit"] });
  const frames = Math.round(duration * fps);
  const start = Date.now();
  for (let i = 0; i < frames; i++) {
    await page.evaluate((x) => window.seek(x), i / fps);
    const jpg = await page.screenshot({ type: "jpeg", quality: 98 });
    if (!ff.stdin.write(jpg)) await once(ff.stdin, "drain");
    if (i % 120 === 0) console.log(`frame ${i}/${frames} (${((Date.now() - start) / 1000).toFixed(0)} s)`);
  }
  ff.stdin.end();
  const [code] = await once(ff, "close");
  console.log(code === 0 ? `wrote ${file}` : `ffmpeg exited with ${code}`);
}
await browser.close();
