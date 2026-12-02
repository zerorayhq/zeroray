// Flow A in the four browsers of FR-ACC-01. Projects: Chrome (Chromium),
// Firefox, Edge (the installed msedge channel) and WebKit for Safari.
// The suite runs only against a live installation prepared by
// `go run ./test/e2e/cmd/e2eprepare`; see test/e2e/README.md.
import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './tests',
  timeout: 120_000,
  // Logins share TOTP state per user, so the browsers run one after another.
  workers: 1,
  fullyParallel: false,
  retries: 0,
  reporter: [['list'], ['json', { outputFile: 'results.json' }]],
  use: {
    ignoreHTTPSErrors: process.env.ZERORAY_E2E_IGNORE_TLS === '1',
    // Bound every click and navigation, so a missed redirect fails with a
    // message instead of waiting for the test timeout.
    actionTimeout: 30_000,
    navigationTimeout: 60_000,
    trace: 'off',
    // No screenshots: a failure on the TOTP setup page would capture the
    // secret (QR code) into test-results and CI artifacts.
    screenshot: 'off',
    video: 'off',
  },
  projects: [
    { name: 'chrome', use: { ...devices['Desktop Chrome'] } },
    { name: 'firefox', use: { ...devices['Desktop Firefox'] } },
    { name: 'edge', use: { ...devices['Desktop Edge'], channel: 'msedge' } },
    { name: 'webkit', use: { ...devices['Desktop Safari'] } },
  ],
});
