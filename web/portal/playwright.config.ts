// Playwright flows of the portal against the IF-6 fake (WS8 acceptance
// criteria). The web server is the Go test in e2e/server, which embeds the
// build from `npm run build`.
//
// Browsers: Chromium, Firefox and WebKit (Safari engine) everywhere; Edge
// with E2E_EDGE=1 where Microsoft Edge is installed (CI runners). Set
// E2E_BROWSERS=chromium to run a subset.
import { defineConfig, devices } from "@playwright/test";

const port = Number(process.env.E2E_PORT ?? 4173);
const baseURL = `http://127.0.0.1:${port}`;

const all = [
  { name: "chromium", use: { ...devices["Desktop Chrome"] } },
  { name: "firefox", use: { ...devices["Desktop Firefox"] } },
  { name: "webkit", use: { ...devices["Desktop Safari"] } },
  ...(process.env.E2E_EDGE ? [{ name: "edge", use: { ...devices["Desktop Edge"], channel: "msedge" } }] : []),
];
const wanted = process.env.E2E_BROWSERS?.split(",").map((s) => s.trim());
const projects = wanted ? all.filter((p) => wanted.includes(p.name)) : all;

export default defineConfig({
  testDir: "e2e",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  // Room for up to three bounded navigation attempts (e2e/fixtures.ts).
  timeout: process.env.CI ? 120_000 : 30_000,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL,
    trace: "off",
    locale: "en-US",
  },
  projects,
  webServer: {
    command: "go test -count=1 -timeout 0 -run TestServePortalE2E ./e2e/server",
    url: `${baseURL}/__e2e/health`,
    env: { ZERORAY_PORTAL_E2E_ADDR: `127.0.0.1:${port}` },
    reuseExistingServer: !process.env.CI,
    timeout: 180_000,
    stdout: "pipe",
  },
});
