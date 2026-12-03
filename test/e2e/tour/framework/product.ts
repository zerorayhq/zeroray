// Product facts the generated scenarios are built from, read from the
// repository the suite was checked out with: the Admin API operations and
// their roles (web/admin/src/generated/operations.ts, generated from the
// contract) and the admin navigation (web/admin/src/nav.ts). The Go guard
// (test/e2e/tour/coverage) parses the same files the same way.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Role } from './catalogue';
import { repoRoot } from './paths';

export interface Operation {
  id: string;
  method: string;
  path: string;
  roles: string[];
}

export interface NavEntry {
  href: string;
  op: string;
}

export const roleNames: Record<string, string> = {
  'system-admin': 'System Administrator',
  'policy-admin': 'Policy Administrator',
  auditor: 'Auditor',
  'access-approver': 'Access Approver',
};

export function operations(): Operation[] {
  const text = readFileSync(join(repoRoot, 'web/admin/src/generated/operations.ts'), 'utf8');
  const re = /^\s*(\w+): \{ method: "(\w+)", path: "([^"]+)", roles: \[([^\]]*)\] \},?$/gm;
  const out: Operation[] = [];
  for (const m of text.matchAll(re)) {
    out.push({ id: m[1]!, method: m[2]!, path: m[3]!, roles: [...m[4]!.matchAll(/"([^"]+)"/g)].map((r) => r[1]!) });
  }
  if (out.length < 10) throw new Error('could not parse web/admin/src/generated/operations.ts');
  return out;
}

export function navigation(): NavEntry[] {
  const text = readFileSync(join(repoRoot, 'web/admin/src/nav.ts'), 'utf8');
  const out = [...text.matchAll(/\{ href: "([^"]+)", label: "[^"]+", op: "(\w+)" \}/g)].map((m) => ({ href: m[1]!, op: m[2]! }));
  if (out.length < 5) throw new Error('could not parse web/admin/src/nav.ts');
  return out;
}

export function allowed(op: Operation, role: Role): boolean {
  return op.roles.includes(roleNames[role] ?? '');
}

/** Languages of the admin UI and the portal (FR-UI-01, ADR-0057) with their localStorage keys. */
export const languages = ['en', 'de', 'it', 'ru', 'bg', 'cs', 'ro-MD'] as const;
export const languageStorage = { admin: 'zeroray.admin.language', portal: 'zeroray.portal.language' };
