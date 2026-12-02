// Playwright suite of the admin UI against a stateful fake of the IF-1
// Admin API (WS7 acceptance criteria). The web server is the Go test in
// e2e/server, which embeds the build from `npm run build`.
//
// Browsers: Chromium, Firefox and WebKit; E2E_BROWSERS=chromium runs a subset
// (cloud sessions have Chromium only).
import { defineConfig, devices } from "@playwright/test";

const port = Number(process.env.E2E_PORT ?? 4174);
const baseURL = `http://127.0.0.1:${port}`;

const all = [
  { name: "chromium", use: { ...devices["Desktop Chrome"] } },
  // Firefox is the slowest engine on the shared CI runner; at most two of
  // its tests run at a time there so it does not starve the others.
  { name: "firefox", use: { ...devices["Desktop Firefox"] }, ...(process.env.CI ? { workers: 2 } : {}) },
  { name: "webkit", use: { ...devices["Desktop Safari"] } },
];
const wanted = process.env.E2E_BROWSERS?.split(",").map((s) => s.trim());
const projects = wanted ? all.filter((p) => wanted.includes(p.name)) : all;

export default defineConfig({
  testDir: "e2e",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL,
    trace: "off",
    locale: "en-US",
    viewport: { width: 1400, height: 900 },
  },
  projects,
  webServer: {
    command: "go test -count=1 -timeout 0 -run TestServeAdminE2E ./e2e/server",
    url: `${baseURL}/__e2e/health`,
    env: { ZERORAY_ADMIN_E2E_ADDR: `127.0.0.1:${port}` },
    reuseExistingServer: !process.env.CI,
    timeout: 180_000,
    stdout: "pipe",
  },
});
