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
// A profile with scope: runs only the features it lists (no UXT_SCOPE).
// --require-all-pass is the release gate of NFR-QA-02: the run fails unless
// every feature passes (framework/reporter.ts, gateProblems).
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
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

// The profile's scope (feature IDs), the same lookup as framework/profile.ts:
// a name under profiles/ or a path. There is no UXT_SCOPE: the scope is what
// the gates count as the whole catalogue, so only a profile file sets it.
// A profile with extends inherits the base profile's scope unless it sets
// its own (framework/profile.ts readProfileFile).
function profileScope() {
  const name = env.UXT_PROFILE;
  if (!name) return [];
  const path = name.endsWith('.yaml') || name.includes('/') ? (isAbsolute(name) ? name : resolve(name)) : join(root, 'profiles', `${name}.yaml`);
  if (!existsSync(path)) return [];
  const own = parse(readFileSync(path, 'utf8')) ?? {};
  if (own.scope !== undefined || own.extends === undefined) return own.scope ?? [];
  const base = join(root, 'profiles', `${own.extends}.yaml`);
  return existsSync(base) ? (parse(readFileSync(base, 'utf8'))?.scope ?? []) : [];
}

const grepIds = (ids) => `(^| )(${ids.map(escape).join('|')})(\\[| )`;

function playwright(args) {
  const res = spawnSync('npx', ['playwright', 'test', ...args], { cwd: root, env, stdio: 'inherit' });
  process.exit(res.status ?? 1);
}

switch (cmd) {
  case 'run': {
    if (env.UXT_LEVEL && !['smoke', 'full'].includes(env.UXT_LEVEL)) usage(2);
    if (env.UXT_EVIDENCE && !['failures', 'full'].includes(env.UXT_EVIDENCE)) usage(2);
    const args = [];
    // A scoped profile (scope:) runs only its features. --only names
    // features explicitly and wins; --area narrows the scope to one area.
    // Both make a narrowed run (framework/reporter.ts).
    const scope = profileScope();
    if (env.UXT_ONLY) {
      args.push('--grep', grepIds(env.UXT_ONLY.split(',').map((s) => s.trim()).filter(Boolean)));
    } else if (env.UXT_AREA) {
      const inArea = scope.filter((id) => id.startsWith(`${env.UXT_AREA}.`));
      if (scope.length === 0) args.push('--grep', `(^| )${escape(env.UXT_AREA)}\\.`);
      else if (inArea.length > 0) args.push('--grep', grepIds(inArea));
      else args.push('--grep', '(?!)', '--pass-with-no-tests');
    } else if (scope.length > 0) {
      args.push('--grep', grepIds(scope));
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
