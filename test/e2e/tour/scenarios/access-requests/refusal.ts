// The policy refusal check of the time-limited access features (requests.ts
// refused()), without browser dependencies so the unit tests can load it
// (unit/refusal.test.ts).

/** Reasons of the denied page that mean the policy refused the user (IF-6, data plane denyReason). */
export const policyDenialReasons = ['policy_denied', 'no_policy'];

/**
 * Whether a hop of refused() is the data plane's policy refusal on the
 * application host: the denied page /.zeroray/denied with a policy-denial
 * reason, or a 403 on the original path whose body names one. A 403 or a
 * denied page anywhere else (the portal's CSRF check, the callback, the
 * denied page with reason error or second_factor_required) is not a policy
 * decision and does not count.
 */
export function isPolicyRefusal(hop: { status: number; url: URL; body?: string }, appHost: string, originalPath: string): boolean {
  if (hop.url.hostname !== appHost) return false;
  if (hop.url.pathname === '/.zeroray/denied') return policyDenialReasons.includes(hop.url.searchParams.get('reason') ?? '');
  if (hop.status === 403 && hop.url.pathname === originalPath) return policyDenialReasons.some((r) => (hop.body ?? '').includes(r));
  return false;
}
