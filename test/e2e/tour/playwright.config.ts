// Feature tour (ADR-0061). Run it through bin/tour.mjs, which sets the UXT_*
// variables from its options; see README.md. The browsers come from
// UXT_BROWSERS, else the profile, else Chrome only.
import { join } from 'node:path';
import { defineConfig, devices, type Project } from '@playwright/test';
import { outputDir } from './framework/paths';
import { loadProfile } from './framework/profile';

function browsers(): string[] {
  if (process.env.UXT_BROWSERS) return process.env.UXT_BROWSERS.split(',').map((b) => b.trim()).filter(Boolean);
  try {
    return loadProfile().browsers;
  } catch {
    return ['chrome'];
  }
}

const projects: Record<string, Project> = {
  chrome: { name: 'chrome', use: { ...devices['Desktop Chrome'] } },
  edge: { name: 'edge', use: { ...devices['Desktop Edge'], channel: 'msedge' } },
  firefox: { name: 'firefox', use: { ...devices['Desktop Firefox'] } },
  webkit: { name: 'webkit', use: { ...devices['Desktop Safari'] } },
};

const evidence = process.env.UXT_EVIDENCE === 'full' ? 'on' : 'retain-on-failure';

export default defineConfig({
  testDir: './scenarios',
  outputDir: join(outputDir, 'test-results'),
  globalSetup: './framework/setup.ts',
  globalTeardown: './framework/teardown.ts',
  // Features share test accounts, one-time codes and the installation;
  // framework/otp.ts keeps used one-time code periods without a lock and
  // relies on a single worker.
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 5 * 60_000,
  expect: { timeout: 15_000 },
  reporter: [
    ['list'],
    ['json', { outputFile: join(outputDir, 'results.json') }],
    ['junit', { outputFile: join(outputDir, 'junit.xml') }],
    ['./framework/reporter.ts'],
  ],
  use: {
    // Sign-in happens in an untraced browser (framework/idp.ts), so traces
    // and videos never show identity provider pages.
    trace: evidence,
    video: evidence,
    screenshot: 'off',
    actionTimeout: 30_000,
    navigationTimeout: 45_000,
  },
  projects: browsers().map((b) => {
    const p = projects[b];
    if (!p) throw new Error(`unknown browser ${b} (chrome, edge, firefox, webkit)`);
    return p;
  }),
});
