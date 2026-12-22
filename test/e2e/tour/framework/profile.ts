// Install profile (profiles/<name>.yaml, schema/profile.schema.json): what
// the installation is and offers. No secrets. Every field can be set or
// overridden by an environment variable UXT_<FIELD> (upper case), so CI and
// `docker run` need no file: lists are comma-separated, existing_apps is JSON.
import { existsSync, readFileSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { parse } from 'yaml';
import type { Browser, Capability } from './catalogue';
import { tourRoot } from './paths';

export interface ExistingApp {
  /** Application name as shown in the portal and the admin UI. */
  name: string;
  protocol: 'http' | 'https' | 'ssh' | 'telnet' | 'vnc' | 'rdp';
  /** HTTP: text the application's first page contains. */
  expect?: string;
  /** Recording mode the application is configured with (remote only). */
  recording?: 'off' | 'on' | 'required';
  /** A tour kit service: echo is the kit's echo target (test/e2e/cmd/tourkit), capability echo-target. */
  kit?: 'echo';
}

export interface Profile {
  name: string;
  kind: 'play' | 'single-node' | 'k8s' | 'k3d' | 'dev' | 'other';
  portal_url: string;
  admin_url: string;
  idp_issuer: string;
  /** Display name of the identity provider the test accounts belong to (picker and dry-runs). */
  idp_name?: string;
  tunnel_url?: string;
  /** Extra CA bundle (PEM) the installation's certificates chain to. */
  ca_file?: string;
  /** Accept certificates that do not verify (self-signed installs); certificates.public-chain then fails. */
  tls_insecure: boolean;
  /** Host overrides for Chromium, "host=ip" pairs. */
  resolve: string[];
  /** Whether the tour may create and delete run-scoped data (level full). */
  mutable: boolean;
  capabilities: Capability[];
  /** Capabilities the installation must offer; the start-up probe fails without one (capability regression). */
  expect_capabilities: Capability[];
  /** Every active feature must run here, except those in allow_not_run (reporter guard). */
  expect_run: boolean;
  /** Active features that may end not run here, with the reason. */
  allow_not_run: Record<string, string>;
  /**
   * Feature IDs this profile is for; empty means the whole catalogue. A run
   * selects only these (bin/tour.mjs), and for the gates the scope is the
   * whole catalogue of the run (framework/reporter.ts). Set only in the
   * profile file: there is no UXT_SCOPE.
   */
  scope: string[];
  /** Active features another profile runs instead (feature ID -> profile name); the gates leave them out. */
  runs_elsewhere: Record<string, string>;
  siem_sink: string;
  webhook_stub: string;
  /**
   * Kit hook: a shell command the tour runs with a subcommand and its
   * arguments for changes no API offers (framework/kit.ts kitHook,
   * kit/k3d-hook.sh), or none. Capability kit-hook; a profile whose hook also
   * starts run-scoped ray containers declares kit-ray in capabilities.
   */
  kit_cmd: string;
  /**
   * ACME directory URL as the control plane reaches it, or none. With
   * acme_domain it gives capability acme (certificates.acme-issue).
   */
  acme_directory: string;
  /**
   * Domain under which run-scoped host names (<run-scoped name>.<domain>)
   * reach the data plane from the ACME server, for TLS-ALPN-01, or none.
   */
  acme_domain: string;
  /**
   * Prometheus run by the Prometheus Operator that scrapes the installation,
   * or none. With grafana_url it gives capability prometheus-operator.
   */
  prometheus_url: string;
  /** Grafana with the dashboard sidecar (anonymous viewing), or none. */
  grafana_url: string;
  browsers: Browser[];
  existing_apps: ExistingApp[];
  /** Product version the installation must report; empty accepts any. */
  expect_version?: string;
}

// scope has no UXT_SCOPE override: it decides what the gates count as the
// whole catalogue, so only a profile file may set it (review of #209).
const listFields = ['capabilities', 'expect_capabilities', 'browsers', 'resolve'] as const;
const boolFields = ['mutable', 'tls_insecure', 'expect_run'] as const;
const stringFields = [
  'name',
  'kind',
  'portal_url',
  'admin_url',
  'idp_issuer',
  'idp_name',
  'tunnel_url',
  'ca_file',
  'siem_sink',
  'webhook_stub',
  'kit_cmd',
  'acme_directory',
  'acme_domain',
  'prometheus_url',
  'grafana_url',
  'expect_version',
] as const;

export function profilePath(name: string): string {
  if (name.endsWith('.yaml') || name.includes('/')) return isAbsolute(name) ? name : resolve(name);
  return join(tourRoot, 'profiles', `${name}.yaml`);
}

/**
 * The fields of a profile file. A profile with `extends: <name>` starts from
 * the profile of that name under profiles/ and replaces the top-level
 * fields it sets itself (no deep merge; `name` and `extends` are its own).
 * One level only: the base must not extend another profile. bin/tour.mjs and
 * the tour-coverage guard (coverage.go) resolve it the same way.
 */
export function readProfileFile(name: string): Record<string, unknown> {
  const path = profilePath(name);
  if (!existsSync(path)) throw new Error(`profile ${name}: ${path} does not exist`);
  const own = (parse(readFileSync(path, 'utf8')) ?? {}) as Record<string, unknown>;
  if (own.extends === undefined) return own;
  const baseName = String(own.extends);
  if (!/^[a-z0-9][a-z0-9-]*$/.test(baseName)) throw new Error(`profile ${name}: extends must name a profile under profiles/, not ${baseName}`);
  const basePath = profilePath(baseName);
  if (!existsSync(basePath)) throw new Error(`profile ${name}: extends ${baseName}, but ${basePath} does not exist`);
  const base = (parse(readFileSync(basePath, 'utf8')) ?? {}) as Record<string, unknown>;
  if (base.extends !== undefined) throw new Error(`profile ${name}: extends ${baseName}, which extends another profile (one level only)`);
  const merged: Record<string, unknown> = { ...base, ...own };
  delete merged.extends;
  return merged;
}

/** Loads the profile named by UXT_PROFILE (a name under profiles/ or a file path) plus UXT_* overrides. */
export function loadProfile(env: NodeJS.ProcessEnv = process.env): Profile {
  const raw: Record<string, unknown> = {};
  const name = env.UXT_PROFILE;
  if (name) Object.assign(raw, readProfileFile(name));
  for (const f of stringFields) {
    const v = env[`UXT_${f.toUpperCase()}`];
    if (v !== undefined && v !== '') raw[f] = v;
  }
  for (const f of listFields) {
    const v = env[`UXT_${f.toUpperCase()}`];
    if (v !== undefined && v !== '') raw[f] = v.split(',').map((s) => s.trim()).filter(Boolean);
  }
  for (const f of boolFields) {
    const v = env[`UXT_${f.toUpperCase()}`];
    if (v !== undefined && v !== '') raw[f] = v === '1' || v === 'true';
  }
  if (env.UXT_EXISTING_APPS) raw.existing_apps = JSON.parse(env.UXT_EXISTING_APPS);
  const missing = ['portal_url', 'admin_url', 'idp_issuer'].filter((f) => !raw[f]);
  if (missing.length > 0) {
    throw new Error(`profile: ${missing.join(', ')} missing (set UXT_PROFILE=<name> or UXT_${missing[0]!.toUpperCase()})`);
  }
  const trim = (u: unknown) => String(u).replace(/\/+$/, '');
  const p: Profile = {
    name: String(raw.name ?? name ?? 'adhoc'),
    kind: (raw.kind as Profile['kind']) ?? 'other',
    portal_url: trim(raw.portal_url),
    admin_url: trim(raw.admin_url),
    idp_issuer: trim(raw.idp_issuer),
    idp_name: raw.idp_name as string | undefined,
    tunnel_url: raw.tunnel_url as string | undefined,
    ca_file: raw.ca_file as string | undefined,
    tls_insecure: raw.tls_insecure === true,
    resolve: (raw.resolve as string[] | undefined) ?? [],
    mutable: raw.mutable === true,
    capabilities: (raw.capabilities as Capability[] | undefined) ?? [],
    expect_capabilities: (raw.expect_capabilities as Capability[] | undefined) ?? [],
    expect_run: raw.expect_run === true,
    allow_not_run: (raw.allow_not_run as Record<string, string> | undefined) ?? {},
    scope: (raw.scope as string[] | undefined) ?? [],
    runs_elsewhere: (raw.runs_elsewhere as Record<string, string> | undefined) ?? {},
    siem_sink: String(raw.siem_sink ?? 'none'),
    webhook_stub: String(raw.webhook_stub ?? 'none'),
    kit_cmd: String(raw.kit_cmd ?? 'none'),
    acme_directory: String(raw.acme_directory ?? 'none'),
    acme_domain: String(raw.acme_domain ?? 'none'),
    prometheus_url: trim(raw.prometheus_url ?? 'none'),
    grafana_url: trim(raw.grafana_url ?? 'none'),
    browsers: (raw.browsers as Browser[] | undefined) ?? ['chrome'],
    existing_apps: (raw.existing_apps as ExistingApp[] | undefined) ?? [],
    expect_version: raw.expect_version as string | undefined,
  };
  if (env.UXT_LEVEL === 'full' && !p.mutable) {
    throw new Error(`profile ${p.name} is not mutable: true, so level full is refused (use --level smoke)`);
  }
  return p;
}

export function existingApps(p: Profile, protocols: ExistingApp['protocol'][]): ExistingApp[] {
  return p.existing_apps.filter((a) => protocols.includes(a.protocol));
}
