// The feature catalogue (catalogue/<area>.yaml): what the tour tests, in
// plain English. The Go guard (test/e2e/tour/coverage, the tour-coverage CI
// job) validates it against schema/catalogue.schema.json; this loader only
// reads it and checks what the runtime depends on.
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { parse } from 'yaml';
import { tourRoot } from './paths';

export type Role = 'system-admin' | 'policy-admin' | 'auditor' | 'access-approver' | 'user-allowed' | 'user-denied' | 'user-mfa' | 'user-totp';
/** Admin roles of section 5.9, plus the Access Approver of ADR-0069 (priority L). */
export const adminRoles: Role[] = ['system-admin', 'policy-admin', 'auditor', 'access-approver'];

export type Capability =
  | 'existing-http-app'
  | 'existing-remote-app'
  | 'app-routing'
  | 'recording'
  | 'multiple-idps'
  | 'totp-user'
  | 'webauthn-user'
  | 'kit-hook'
  | 'kit-ray'
  | 'echo-target'
  | 'remote-targets'
  | 'siem-sink'
  | 'webhook-stub'
  | 'acme'
  | 'keycloak-admin'
  | 'break-glass'
  | 'target-account'
  | 'long-running'
  | 'prometheus-operator'
  | 'single-node-front'
  | 'kubernetes-operator';

export type Browser = 'chrome' | 'firefox' | 'edge' | 'webkit';

export interface Owner {
  ws: number;
  agent: string;
}

export interface Feature {
  id: string;
  area: string;
  title: string;
  requirements: string[];
  owner: Owner;
  status: 'planned' | 'active' | 'quarantined';
  level: 'smoke' | 'full';
  roles: Role[];
  /** Roles that only some paths use; their missing account does not skip the feature. */
  optional_roles?: Role[];
  needs: Capability[];
  browsers?: Browser[];
  generated?: boolean;
  covers: { pages?: string[]; portal_routes?: string[]; operations?: string[] };
  matrix?: Record<string, string[]>;
  data?: string;
  given?: string;
  steps: string[];
  expect: string[];
  spec?: string;
  note?: string;
  issue?: number;
  until?: string;
}

interface AreaFile {
  area: string;
  title?: string;
  owner: Owner;
  features: Omit<Feature, 'area' | 'owner' | 'needs'> & { owner?: Owner; needs?: Capability[] }[];
}

let cache: Map<string, Feature> | undefined;

/** Every feature of every area file, by id. */
export function catalogue(): Map<string, Feature> {
  if (cache) return cache;
  const dir = join(tourRoot, 'catalogue');
  const out = new Map<string, Feature>();
  for (const file of readdirSync(dir).filter((f) => f.endsWith('.yaml') && f !== 'excluded.yaml').sort()) {
    const doc = parse(readFileSync(join(dir, file), 'utf8')) as AreaFile;
    for (const raw of doc.features as unknown as (Feature & { owner?: Owner })[]) {
      if (out.has(raw.id)) throw new Error(`catalogue: feature ${raw.id} is defined twice`);
      out.set(raw.id, { ...raw, area: doc.area, owner: raw.owner ?? doc.owner, needs: raw.needs ?? [] });
    }
  }
  cache = out;
  return out;
}

export function featureById(id: string): Feature {
  const f = catalogue().get(id);
  if (!f) throw new Error(`catalogue: no feature ${id} (add it to catalogue/<area>.yaml first)`);
  return f;
}

/** Rows of a data table (catalogue/data/<name>.yaml): a list under `cases`, each with an `id`. */
export function dataCases<T extends { id: string }>(path: string): T[] {
  const doc = parse(readFileSync(join(tourRoot, 'catalogue', path), 'utf8')) as { cases: T[] };
  return doc.cases;
}
