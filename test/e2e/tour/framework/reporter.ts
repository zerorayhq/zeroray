// Tour reporter: the feature matrix (report.md, report.html), the
// machine-readable failures (failures.json, schema/failures.schema.json) and
// the evidence directory. Rows come from the catalogue, so planned features
// show as "not implemented" next to the results of the features that ran.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join, relative } from 'node:path';
import type { FullResult, Reporter, TestCase, TestResult, TestStep } from '@playwright/test/reporter';
import { catalogue, type Feature } from './catalogue';
import { outputDir } from './paths';
import { loadProfile } from './profile';
import { loadSecrets, mask, type Secrets } from './secrets';

export type Outcome = 'pass' | 'fail' | 'not run' | 'not implemented' | 'not applicable' | 'quarantined';

interface Row {
  feature: Feature;
  variant: string;
  browser: string;
  outcome: Outcome;
  note: string;
  durationMs: number;
  evidence: string[];
  failure?: FailureRecord;
}

export interface FailureRecord {
  id: string;
  variant: string | null;
  browser: string;
  title: string;
  requirements: string[];
  owner: { ws: number; agent: string };
  step: string;
  expected: string | null;
  actual: string | null;
  error: string;
  fingerprint: string;
  evidence: string[];
  logs: string | null;
  started_at: string;
  ended_at: string;
}

function annotation(test: TestCase, type: string): string | undefined {
  return test.annotations.find((a) => a.type === type)?.description;
}

/** The innermost failing step's title (a catalogue step), or the test itself. */
function failedStep(steps: TestStep[]): string | undefined {
  for (const s of steps) {
    if (!s.error) continue;
    const inner = failedStep(s.steps);
    if (s.category === 'test.step' && /^(Step \d+|Expect):/.test(s.title)) return s.title;
    if (inner) return inner;
  }
  return undefined;
}

const ansi = /\u001b\[[0-9;]*m/g;

/** Error text without volatile parts, for the fingerprint. */
export function normaliseError(text: string): string {
  return text
    .replace(ansi, '')
    .split('\n')
    .slice(0, 3)
    .join(' ')
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<id>')
    .replace(/uxt-[0-9]{12}-[0-9a-f]{4}-[a-z0-9-]*/g, '<scoped>')
    .replace(/https?:\/\/[^\s'"]+/g, '<url>')
    .replace(/\d+/g, '<n>')
    .replace(/\s+/g, ' ')
    .trim();
}

export function fingerprint(id: string, step: string, error: string): string {
  return createHash('sha256').update(`${id}\n${step.replace(/\d+/g, '<n>')}\n${normaliseError(error)}`).digest('hex').slice(0, 16);
}

function expectedActual(message: string): { expected: string | null; actual: string | null } {
  const clean = message.replace(ansi, '');
  const e = /^\s*Expected[^:]*:\s*(.+)$/m.exec(clean);
  const a = /^\s*(?:Received|Actual)[^:]*:\s*(.+)$/m.exec(clean);
  return { expected: e?.[1]?.trim().slice(0, 500) ?? null, actual: a?.[1]?.trim().slice(0, 500) ?? null };
}

export interface Gate {
  /** Reasons the run fails although no feature failed. */
  problems: string[];
  /** Notes that do not fail the run. */
  hints: string[];
}

interface GateRow {
  feature: Pick<Feature, 'id' | 'status'>;
  variant: string;
  browser: string;
  outcome: Outcome;
  note: string;
}

/**
 * The gates on top of feature failures (NFR-QA-02):
 *
 * - Strict release gate (UXT_REQUIRE_ALL_PASS=1, `tour run --require-all-pass`):
 *   every row must pass; not run, not implemented, not applicable and
 *   quarantined fail the run, and so does a run narrowed with --only or
 *   --area.
 * - Not-run guard (profile `expect_run: true`): an active feature that ends
 *   not run fails the run unless the profile's `allow_not_run` lists it, so a
 *   lost capability or account cannot silently turn a passing feature into
 *   "not run". Runs filtered with --only or --area and level-related skips
 *   are exempt.
 *
 * Both leave out the features the profile's `runs_elsewhere` hands to
 * another profile (the run of that profile, whose `scope` lists them, gates
 * them), with a hint. A profile's `scope` is not a narrowing: the reporter
 * only adds rows for the features in it, and both gates apply to them.
 */
export function gateProblems(rows: GateRow[], filtered: boolean, env: NodeJS.ProcessEnv = process.env): Gate {
  const problems: string[] = [];
  const hints: string[] = [];
  const label = (r: GateRow) => `${r.feature.id}${r.variant ? `[${r.variant}]` : ''} (${r.browser})`;
  let profile: ReturnType<typeof loadProfile> | undefined;
  try {
    profile = loadProfile(env);
  } catch (err) {
    // Without the profile the not-run guard cannot apply; say so instead of
    // switching it off silently.
    console.warn(`tour: the not-run guard is off: the profile could not be loaded (${err instanceof Error ? err.message : String(err)})`);
    profile = undefined;
  }
  // A scoped profile cannot hand features on (the tour-coverage guard
  // refuses it); ignore runs_elsewhere there, so a profile outside the
  // repository cannot excuse its own features either.
  const elsewhere = profile && profile.scope.length === 0 ? profile.runs_elsewhere : {};
  for (const r of rows) {
    const other = elsewhere[r.feature.id];
    if (other && r.outcome !== 'pass') hints.push(`${label(r)}: ${r.outcome}; profile ${profile?.name} hands it to profile ${other} (runs_elsewhere), whose run gates it`);
  }
  if (env.UXT_REQUIRE_ALL_PASS === '1') {
    // A release run covers the whole catalogue: a run narrowed with --only
    // or --area cannot prove that every feature passes.
    if (filtered) problems.push('the strict release gate needs the whole catalogue, but the run was narrowed with --only or --area (UXT_ONLY, UXT_AREA)');
    for (const r of rows) {
      if (r.outcome === 'pass' || elsewhere[r.feature.id]) continue;
      problems.push(`${label(r)}: ${r.outcome}${r.note ? ` (${r.note})` : ''}; the release gate needs every feature to pass`);
    }
  }
  if (profile?.expect_run && !filtered) {
    for (const r of rows) {
      if (r.feature.status !== 'active' || elsewhere[r.feature.id]) continue;
      const allowed = profile.allow_not_run[r.feature.id];
      if (r.outcome === 'pass' && allowed) hints.push(`${label(r)} passed although allow_not_run of profile ${profile.name} lists it; remove it there`);
      if (r.outcome !== 'not run' || allowed || r.note.startsWith('level full')) continue;
      const p = `${label(r)}: not run (${r.note}); profile ${profile.name} expects every active feature to run: restore the capability or account, or list the feature under allow_not_run with a reason`;
      if (!problems.some((x) => x.startsWith(`${label(r)}:`))) problems.push(p);
    }
  }
  return { problems, hints };
}

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const md = (s: string) => s.replace(/\|/g, '\\|').replace(/\n/g, ' ');

export default class TourReporter implements Reporter {
  private rows: Row[] = [];
  private gate: Gate = { problems: [], hints: [] };
  private secrets: Secrets | undefined;
  private filtered = false;
  /** The profile's scope (feature IDs), or undefined for the whole catalogue. */
  private scope: Set<string> | undefined;

  onBegin(): void {
    try {
      this.secrets = loadSecrets();
    } catch {
      this.secrets = undefined;
    }
    this.filtered = Boolean(process.env.UXT_ONLY || process.env.UXT_AREA);
    try {
      const scope = loadProfile().scope;
      this.scope = scope.length > 0 ? new Set(scope) : undefined;
    } catch {
      this.scope = undefined;
    }
    mkdirSync(join(outputDir, 'evidence'), { recursive: true });
  }

  onTestEnd(test: TestCase, result: TestResult): void {
    const id = annotation(test, 'tour-feature');
    if (!id) return;
    const feature = catalogue().get(id);
    if (!feature) return;
    const variant = annotation(test, 'tour-variant') ?? '';
    const browser = test.parent.project()?.name ?? '?';
    const dirName = `${id}${variant ? `[${variant}]` : ''}-${browser}`.replace(/[^A-Za-z0-9.=@[\]-]/g, '_');
    const evDir = join(outputDir, 'evidence', dirName);
    const evidence: string[] = [];
    for (const att of result.attachments) {
      if (!att.path && !att.body) continue;
      mkdirSync(evDir, { recursive: true });
      const ext = att.contentType === 'image/png' ? '.png' : att.contentType === 'application/zip' ? '.zip' : att.contentType.startsWith('video/') ? '.webm' : '';
      const name = att.path ? basename(att.path) : `${att.name}${ext}`;
      const dest = join(evDir, `${String(evidence.length).padStart(2, '0')}-${name}`);
      if (att.path && existsSync(att.path)) copyFileSync(att.path, dest);
      else if (att.body) writeFileSync(dest, att.body);
      else continue;
      evidence.push(relative(outputDir, dest));
    }
    let outcome: Outcome;
    let note = '';
    if (result.status === 'passed') outcome = 'pass';
    else if (result.status === 'skipped') {
      const why = annotation(test, 'tour-outcome') ?? 'not-run: skipped';
      note = why.replace(/^[a-z-]+: ?/, '');
      outcome = why.startsWith('not-implemented')
        ? 'not implemented'
        : why.startsWith('quarantined')
          ? 'quarantined'
          : why.startsWith('not-applicable')
            ? 'not applicable'
            : 'not run';
    } else outcome = feature.status === 'quarantined' ? 'quarantined' : 'fail';
    const cleanup = annotation(test, 'tour-cleanup');
    if (cleanup) note = [note, `cleanup failed: ${mask(cleanup, this.secrets)}`].filter(Boolean).join('; ');

    const row: Row = { feature, variant, browser, outcome, note, durationMs: result.duration, evidence };
    if (outcome === 'fail' || (feature.status === 'quarantined' && result.status !== 'passed' && result.status !== 'skipped')) {
      const message = mask(result.errors.map((e) => e.message ?? e.value ?? '').join('\n') || 'failed', this.secrets).replace(ansi, '');
      const step = failedStep(result.steps) ?? `(test: ${result.status})`;
      const started = result.startTime;
      const ended = new Date(started.getTime() + result.duration);
      row.failure = {
        id,
        variant: variant || null,
        browser,
        title: feature.title,
        requirements: feature.requirements,
        owner: feature.owner,
        step,
        ...expectedActual(message),
        error: message.split('\n').slice(0, 20).join('\n'),
        fingerprint: fingerprint(id, step, message),
        evidence,
        logs: this.collectLogs(evDir, started, ended),
        started_at: started.toISOString(),
        ended_at: ended.toISOString(),
      };
      note = step;
    }
    this.rows.push(row);
  }

  /** Component logs of the failure window through the optional UXT_LOGS_CMD hook. */
  private collectLogs(evDir: string, from: Date, to: Date): string | null {
    const cmd = process.env.UXT_LOGS_CMD;
    if (!cmd) return null;
    const out = spawnSync('sh', ['-c', cmd], {
      encoding: 'utf8',
      timeout: 60_000,
      env: { ...process.env, UXT_FROM: new Date(from.getTime() - 30_000).toISOString(), UXT_TO: new Date(to.getTime() + 30_000).toISOString() },
    });
    mkdirSync(evDir, { recursive: true });
    const file = join(evDir, 'component-logs.txt');
    writeFileSync(file, mask(`${out.stdout ?? ''}${out.stderr ?? ''}`, this.secrets).slice(-2_000_000));
    return relative(outputDir, file);
  }

  async onEnd(result: FullResult): Promise<{ status: FullResult['status'] } | undefined> {
    // "playwright test --list" (tour list) runs nothing: write no report.
    if (process.argv.includes('--list')) return;
    const seen = new Set(this.rows.map((r) => r.feature.id));
    if (!this.filtered) {
      for (const f of catalogue().values()) {
        // A scoped profile (scope:) answers for its features only.
        if (seen.has(f.id) || (this.scope && !this.scope.has(f.id))) continue;
        if (f.status === 'planned') this.rows.push({ feature: f, variant: '', browser: '-', outcome: 'not implemented', note: f.note ?? '', durationMs: 0, evidence: [] });
        else this.rows.push({ feature: f, variant: '', browser: '-', outcome: 'not run', note: `no test ran (spec ${f.spec ?? 'missing'})`, durationMs: 0, evidence: [] });
      }
    }
    this.rows.sort((a, b) => a.feature.id.localeCompare(b.feature.id) || a.variant.localeCompare(b.variant) || a.browser.localeCompare(b.browser));
    const run = existsSync(join(outputDir, 'run.json')) ? (JSON.parse(readFileSync(join(outputDir, 'run.json'), 'utf8')) as Record<string, unknown>) : {};
    const failures = this.rows.flatMap((r) => (r.failure ? [r.failure] : []));
    writeFileSync(
      join(outputDir, 'failures.json'),
      JSON.stringify({ schema: 'zeroray.tour-failures/v1', run, status: result.status, failures }, null, 2) + '\n',
    );
    this.gate = gateProblems(this.rows, this.filtered);
    writeFileSync(join(outputDir, 'report.md'), this.markdown(run, result));
    writeFileSync(join(outputDir, 'report.html'), this.html(run, result));
    const counts = this.counts();
    console.log(`tour: ${Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(', ')}; report ${join(outputDir, 'report.md')}`);
    for (const hint of this.gate.hints) console.log(`tour: ${hint}`);
    if (this.gate.problems.length > 0) {
      console.log(`tour: gate failed (${this.gate.problems.length}):`);
      for (const p of this.gate.problems) console.log(`tour:   ${p}`);
      return { status: 'failed' };
    }
  }

  private counts(): Record<Outcome, number> {
    const c: Record<Outcome, number> = { pass: 0, fail: 0, 'not run': 0, 'not implemented': 0, 'not applicable': 0, quarantined: 0 };
    for (const r of this.rows) c[r.outcome]++;
    return c;
  }

  private header(run: Record<string, unknown>, result: FullResult): string[] {
    return [
      `Installation: ${String(run.profile ?? '?')}, product version ${String(run.productVersion ?? '?')}`,
      `Run: ${String(run.id ?? '?')}, started ${String(run.startedAt ?? '?')}, level ${String(run.level ?? '?')}, browsers ${((run.browsers as string[]) ?? []).join(', ')}`,
      `Suite commit: ${String(run.suiteCommit ?? '?')}; capabilities: ${((run.capabilities as string[]) ?? []).join(', ') || 'none'}`,
      `Result: ${result.status}; ${Object.entries(this.counts()).map(([k, v]) => `${v} ${k}`).join(', ')}`,
      ...(this.gate.problems.length > 0 ? [`Gate: failed, ${this.gate.problems.length} problem(s): ${this.gate.problems.join('; ')}`] : []),
    ];
  }

  private markdown(run: Record<string, unknown>, result: FullResult): string {
    const out = ['# ZeroRay feature tour', '', ...this.header(run, result).map((l) => `- ${l}`), ''];
    out.push('| Feature | Browser | Result | Requirements | Owner | Duration | Note | Evidence |', '| --- | --- | --- | --- | --- | --- | --- | --- |');
    for (const r of this.rows) {
      const ev = r.evidence.filter((e) => e.endsWith('.png') || e.endsWith('.zip')).slice(0, 3).map((e) => `[${basename(e)}](${e})`).join(' ');
      out.push(
        `| \`${r.feature.id}${r.variant ? `[${r.variant}]` : ''}\` ${md(r.feature.title)} | ${r.browser} | **${r.outcome}** | ${r.feature.requirements.join(' ')} | WS${r.feature.owner.ws} ${r.feature.owner.agent} | ${(r.durationMs / 1000).toFixed(1)} s | ${md(r.note)} | ${ev} |`,
      );
    }
    const failed = this.rows.filter((r) => r.failure);
    if (failed.length > 0) {
      out.push('', '## Failures', '');
      for (const r of failed) {
        const f = r.failure!;
        out.push(`### ${f.id}${f.variant ? `[${f.variant}]` : ''} in ${f.browser}`, '');
        if (r.feature.given) out.push(`Given: ${r.feature.given}`, '');
        r.feature.steps.forEach((s, i) => out.push(`${i + 1}. ${f.step.startsWith(`Step ${i + 1}:`) ? `**${s}** (failed)` : s}`));
        out.push('', `Expected: ${r.feature.expect.join(' ')}`, '', `Failed at: ${f.step}`, '', '```', f.error, '```', '', `Fingerprint \`${f.fingerprint}\`, owner WS${f.owner.ws} ${f.owner.agent}.`, '');
      }
    }
    return out.join('\n') + '\n';
  }

  private html(run: Record<string, unknown>, result: FullResult): string {
    const color: Record<Outcome, string> = { pass: '#1a7f37', fail: '#cf222e', 'not run': '#9a6700', 'not implemented': '#57606a', 'not applicable': '#57606a', quarantined: '#8250df' };
    const rows = this.rows
      .map((r) => {
        const ev = r.evidence.filter((e) => e.endsWith('.png') || e.endsWith('.zip')).map((e) => `<a href="${esc(e)}">${esc(basename(e))}</a>`).join(' ');
        const steps = r.feature.steps.map((s) => `<li>${esc(s)}</li>`).join('');
        return `<tr><td><code>${esc(r.feature.id + (r.variant ? `[${r.variant}]` : ''))}</code><br>${esc(r.feature.title)}<details><summary>steps</summary><ol>${steps}</ol><p>${esc(r.feature.expect.join(' '))}</p></details></td><td>${esc(r.browser)}</td><td style="color:${color[r.outcome]};font-weight:600">${esc(r.outcome)}</td><td>${esc(r.feature.requirements.join(' '))}</td><td>WS${r.feature.owner.ws} ${esc(r.feature.owner.agent)}</td><td>${(r.durationMs / 1000).toFixed(1)} s</td><td>${esc(r.note)}${r.failure ? `<pre>${esc(r.failure.error)}</pre>` : ''}</td><td>${ev}</td></tr>`;
      })
      .join('\n');
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>ZeroRay feature tour</title><meta name="viewport" content="width=device-width,initial-scale=1"><style>body{font:14px system-ui,sans-serif;margin:16px;color:#1f2328;background:#fff}table{border-collapse:collapse;width:100%}td,th{border:1px solid #d0d7de;padding:4px 6px;vertical-align:top;text-align:left}pre{white-space:pre-wrap;max-width:60ch;font-size:12px}</style></head><body><h1>ZeroRay feature tour</h1><ul>${this.header(run, result).map((l) => `<li>${esc(l)}</li>`).join('')}</ul><table><thead><tr><th>Feature</th><th>Browser</th><th>Result</th><th>Requirements</th><th>Owner</th><th>Duration</th><th>Note</th><th>Evidence</th></tr></thead><tbody>${rows}</tbody></table></body></html>\n`;
  }

  printsToStdio(): boolean {
    return false;
  }
}
