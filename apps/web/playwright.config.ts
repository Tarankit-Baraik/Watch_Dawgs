import { defineConfig } from "@playwright/test";

// shortcut: runs against an already-running local stack with the installed Chrome, so no browser download;
// add it to CI (Postgres, fixture feeds, API and web server) if UI regressions start slipping through.
export default defineConfig({
  testDir: "e2e",
  timeout: 120_000,
  use: { baseURL: process.env.E2E_BASE_URL ?? "http://localhost:3000", channel: "chrome" },
});
