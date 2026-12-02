// Shared by the generated RBAC features: calls each Admin API operation in a
// way that cannot change anything and compares the answer with the role table.
import type { AdminApi } from '../../framework/api';
import type { Role } from '../../framework/catalogue';
import { allowed, roleNames, type Operation } from '../../framework/product';

/** A UUIDv7 that no object has. */
const missing = '01900000-0000-7000-8000-000000000000';

/** Operations outside the matrix: sign-in and sign-out (they would end the session), and the unauthenticated login calls. */
const outside = new Set(['adminLogout']);

export function inMatrix(op: Operation): boolean {
  return op.roles.length > 0 && !outside.has(op.id);
}

export async function checkOperations(api: AdminApi, role: Role, ops: Operation[]): Promise<string[]> {
  const wrong: string[] = [];
  for (const op of ops) {
    const path = op.path.replace('{id}', missing).replace('{version}', '1');
    const res = await api.raw(op.method, path, op.method === 'GET' ? {} : { body: {}, headers: { 'Content-Type': op.method === 'PATCH' ? 'application/merge-patch+json' : 'application/json' } });
    const status = res.status();
    const may = allowed(op, role);
    if (status === 401) wrong.push(`${op.id} ${op.method} ${op.path}: 401 (the session was not accepted)`);
    else if (may && status === 403) wrong.push(`${op.id} ${op.method} ${op.path}: 403, but the role table allows ${role}`);
    else if (!may && status !== 403) wrong.push(`${op.id} ${op.method} ${op.path}: ${status}, but the role table refuses ${role} (want 403)`);
    else if (may && op.method !== 'GET' && status < 300) wrong.push(`${op.id} ${op.method} ${op.path}: ${status}, an empty or unknown-object request succeeded`);
  }
  return wrong;
}

/**
 * Admin roles the account holds beyond its declared one. Roles that an admin
 * role mapping of the account's identity provider grants (for example a
 * group mapped to two roles) make the matrix uncheckable with this account:
 * the result is "explained" and the feature is not run. Roles that no
 * mapping grants are a defect of the role resolution: "unexplained".
 */
export async function extraRoles(
  api: AdminApi,
  role: Role,
  sysadmin: AdminApi,
): Promise<{ explained: boolean; message: string } | undefined> {
  const me = await api.me<{ roles?: string[]; idp_id?: string | null }>();
  const others = (me.roles ?? []).filter((r) => r !== roleNames[role]);
  if (others.length === 0) return undefined;
  const advice = `give the ${role} account only ${roleNames[role]}`;
  const mappings = await sysadmin.list<{ idp_id: string; group_id: string; role: string }>('/admin-role-mappings');
  const granted = new Set(mappings.filter((m) => m.idp_id === me.idp_id).map((m) => m.role));
  const unexplained = others.filter((r) => !granted.has(r));
  if (unexplained.length > 0) {
    return { explained: false, message: `the ${role} account holds ${unexplained.join(', ')}, which no admin role mapping of its identity provider grants` };
  }
  const groups = mappings.filter((m) => m.idp_id === me.idp_id && others.includes(m.role)).map((m) => `${m.group_id} -> ${m.role}`);
  return { explained: true, message: `the ${role} account also holds ${others.join(', ')} that admin role mappings of its identity provider grant (${groups.join(', ')}; the tour cannot see the account's group membership, so it does not check which mapping applies); ${advice}` };
}
