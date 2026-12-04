#!/usr/bin/env node
// Entry point of the feature tour (ADR-0061, README.md).
//
//   tour run --profile <name|file> [--level smoke|full] [--only <ids>] [--area <a>]
//            [--browsers chrome[,firefox,...]] [--evidence failures|full]
//            [--secrets <file>] [--include-quarantined] [--output <dir>]
//            [--require-all-pass]
//   tour sweep --profile <name|file> [--secrets <file>]
//   tour list
//
// Every option can also be given as a UXT_* variable (UXT_PROFILE,
// UXT_LEVEL, UXT_ONLY, UXT_AREA, UXT_BROWSERS, UXT_EVIDENCE,
// UXT_SECRETS_FILE, UXT_OUTPUT_DIR, UXT_REQUIRE_ALL_PASS=1); options win.
// --require-all-pass is the release gate of NFR-QA-02: the run fails unless
// every feature passes (framework/reporter.ts, gateProblems).
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const [cmd, ...rest] = process.argv.slice(2);

const flags = {
  '--profile': 'UXT_PROFILE',
  '--profile-file': 'UXT_PROFILE',
  '--level': 'UXT_LEVEL',
  '--only': 'UXT_ONLY',
  '--area': 'UXT_AREA',
  '--browsers': 'UXT_BROWSERS',
  '--evidence': 'UXT_EVIDENCE',
  '--secrets': 'UXT_SECRETS_FILE',
  '--output': 'UXT_OUTPUT_DIR',
};

function usage(code) {
  console.error('usage: tour run --profile <name> [--level smoke|full] [--only <ids>] [--area <area>] [--browsers chrome] [--evidence failures|full] [--secrets <file>] [--require-all-pass]');
  console.error('       tour sweep --profile <name> [--secrets <file>]');
  console.error('       tour list');
  process.exit(code);
}

const env = { ...process.env };
for (let i = 0; i < rest.length; i++) {
  const a = rest[i];
  const [name, inline] = a.includes('=') ? [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)] : [a, undefined];
  if (name === '--include-quarantined') env.UXT_INCLUDE_QUARANTINED = '1';
  else if (name === '--require-all-pass') env.UXT_REQUIRE_ALL_PASS = '1';
  else if (name === '--file-issues') {
    console.error('tour: --file-issues is not implemented yet (tour-triage follow-up, ADR-0061); failures.json is written as usual');
  } else if (flags[name]) {
    const v = inline ?? rest[++i];
    if (v === undefined) usage(2);
    env[flags[name]] = ['--output', '--secrets', '--profile-file'].includes(name) ? resolve(v) : v;
  } else if (name === '--help' || name === '-h') usage(0);
  else {
    console.error(`tour: unknown option ${a}`);
    usage(2);
  }
}

function catalogue() {
  const dir = join(root, 'catalogue');
  return readdirSync(dir)
    .filter((f) => f.endsWith('.yaml') && f !== 'excluded.yaml')
    .sort()
    .flatMap((f) => parse(readFileSync(join(dir, f), 'utf8')).features);
}

const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function playwright(args) {
  const res = spawnSync('npx', ['playwright', 'test', ...args], { cwd: root, env, stdio: 'inherit' });
  process.exit(res.status ?? 1);
}

switch (cmd) {
  case 'run': {
    if (env.UXT_LEVEL && !['smoke', 'full'].includes(env.UXT_LEVEL)) usage(2);
    if (env.UXT_EVIDENCE && !['failures', 'full'].includes(env.UXT_EVIDENCE)) usage(2);
    const args = [];
    if (env.UXT_ONLY) {
      const ids = env.UXT_ONLY.split(',').map((s) => s.trim()).filter(Boolean);
      args.push('--grep', `(^| )(${ids.map(escape).join('|')})(\\[| )`);
    } else if (env.UXT_AREA) {
      args.push('--grep', `(^| )${escape(env.UXT_AREA)}\\.`);
    }
    playwright(args);
    break;
  }
  case 'sweep':
    env.UXT_LEVEL = 'full';
    playwright(['--grep', '@tour-sweep-only', '--pass-with-no-tests']);
    break;
  case 'list':
    for (const f of catalogue()) {
      console.log(`${f.status.padEnd(11)} ${f.level.padEnd(5)} ${f.id.padEnd(48)} ${f.requirements.join(' ')}`);
    }
    break;
  default:
    usage(2);
}
