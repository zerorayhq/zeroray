// Run identity and run-scoped names. Everything the tour creates is named
// uxt-<run id>-<suffix>, where the run id starts with the UTC start time
// (yyyymmddhhmm), so the sweeper can remove leftovers of crashed runs that
// are older than 24 hours without any other state.
import { randomBytes } from 'node:crypto';

export interface RunInfo {
  id: string;
  startedAt: string;
  profile: string;
  level: 'smoke' | 'full';
  browsers: string[];
  suiteCommit: string;
  productVersion: string;
  /** Which capabilities the start-up probe found, and from where. */
  capabilities: string[];
}

export function newRunId(now = new Date()): string {
  const p = (n: number) => String(n).padStart(2, '0');
  const stamp = `${now.getUTCFullYear()}${p(now.getUTCMonth() + 1)}${p(now.getUTCDate())}${p(now.getUTCHours())}${p(now.getUTCMinutes())}`;
  return `${stamp}-${randomBytes(2).toString('hex')}`;
}

export function runInfo(): RunInfo {
  const raw = process.env.UXT_RUN_INFO;
  if (!raw) throw new Error('the tour runs only through playwright.config.ts (global setup did not run)');
  return JSON.parse(raw) as RunInfo;
}

/** A run-scoped name: lower case, DNS-label safe, at most 63 characters. */
export function scopedName(runId: string, suffix: string): string {
  const name = `uxt-${runId}-${suffix}`.toLowerCase().replace(/[^a-z0-9-]/g, '-');
  return name.slice(0, 63).replace(/-+$/, '');
}

const scoped = /^uxt-(\d{12})-[0-9a-f]{4}-/;

/** True when name is run-scoped and its run started more than maxAgeMs ago. */
export function isStale(name: string | undefined, now = Date.now(), maxAgeMs = 24 * 3600 * 1000): boolean {
  const m = name ? scoped.exec(name) : null;
  if (!m) return false;
  const s = m[1]!;
  const started = Date.UTC(+s.slice(0, 4), +s.slice(4, 6) - 1, +s.slice(6, 8), +s.slice(8, 10), +s.slice(10, 12));
  return now - started > maxAgeMs;
}

export function isRunScoped(name: string | undefined, runId: string): boolean {
  return Boolean(name?.startsWith(`uxt-${runId}-`));
}
