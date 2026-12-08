import { expect, test } from "@playwright/test";

// Needs the local stack: Postgres, ingested feeds, the API on :8000 and `npm run dev` on :3000, plus user analyst1.
const PAGES = ["/", "/overview", "/upload", "/findings", "/plans", "/tickets", "/audit", "/about"];

const SBOM = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  components: [{ purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", scope: "required" }],
};

test("every page renders without console errors", async ({ page }) => {
  const errors: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(`${page.url()}: ${m.text()}`);
  });
  page.on("pageerror", (e) => errors.push(`${page.url()}: ${e.message}`));
  for (const path of PAGES) {
    await page.goto(path);
    await expect(page.locator("h1")).toBeVisible();
  }
  expect(errors).toEqual([]);
});

test("upload an SBOM, then open its findings, a finding and its upgrade plan", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(() => localStorage.setItem("watch-dawgs-actor", "analyst1"));
  await page.goto("/upload");
  await page.setInputFiles('input[type="file"]', {
    name: "e2e-check.cdx.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(SBOM)),
  });
  await page.getByLabel("Application name").fill("e2e-check"); // fixed name: re-runs reconcile instead of piling up
  await page.getByRole("button", { name: "Upload and scan" }).click();
  await expect(page.getByText(/Scan #\d+ of e2e-check complete/)).toBeVisible({ timeout: 90_000 });

  await page.getByRole("link", { name: "Review findings" }).click();
  const first = page.locator("tbody a.mono").first();
  await expect(first).toBeVisible();
  await first.click();
  await expect(page).toHaveURL(/\/findings\/\d+$/);
  await expect(page.locator("h1")).toContainText(/CVE-\d{4}-\d+|GHSA-/);
  await expect(page.getByText("org.apache.logging.log4j:log4j-core").first()).toBeVisible();

  await page.goto("/plans");
  await page.getByLabel("Application").selectOption({ label: "e2e-check" });
  await expect(page.getByText("org.apache.logging.log4j:log4j-core").first()).toBeVisible();
});
