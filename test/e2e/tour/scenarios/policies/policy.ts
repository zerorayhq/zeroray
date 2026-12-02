// Helpers of the policy features.
import type { AdminApi } from '../../framework/api';
import type { Profile } from '../../framework';

export async function testIdp(api: AdminApi, profile: Profile): Promise<string> {
  const idps = await api.list<{ id: string; issuer: string }>('/identity-providers');
  const idp = idps.find((p) => p.issuer?.replace(/\/+$/, '') === profile.idp_issuer) ?? idps[0];
  if (!idp) throw new Error('no identity provider configured');
  return idp.id;
}

/** Replaces the "$IDP" placeholder of a data case with the real ID. */
export function withIdp<T>(node: T, idp: string): T {
  return JSON.parse(JSON.stringify(node).split('"$IDP"').join(JSON.stringify(idp))) as T;
}

export function doc(root: unknown): { schema: string; root: unknown } {
  return { schema: 'zeroray.policy/v1', root };
}

export interface Evaluation {
  decision: 'allow' | 'deny';
  reason: string;
  deciding_path?: string | null;
  trace: unknown[];
}
