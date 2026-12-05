// Why a feature does not run in a test (framework/index.ts): planned,
// quarantined, browser, level, capabilities and accounts. Kept free of
// Playwright so the unit tests can load it (unit/skip.test.ts).
import type { Browser, Feature, Role } from './catalogue';
import type { RunInfo } from './run';
import { accountFor, type Secrets } from './secrets';

/** Why the feature cannot run here, or undefined. */
export function skipReason(entry: Feature, run: Pick<RunInfo, 'level' | 'capabilities'>, browser: Browser, secrets: Secrets, variant?: { key: string; value: string }): string | undefined {
  if (entry.status === 'planned') return 'not-implemented: status planned';
  if (entry.status === 'quarantined' && process.env.UXT_INCLUDE_QUARANTINED !== '1') {
    return `quarantined: until ${entry.until} (issue #${entry.issue})`;
  }
  if (entry.browsers && !entry.browsers.includes(browser)) return `not-applicable: not run in ${browser}`;
  if (entry.level === 'full' && run.level !== 'full') return 'not-run: level full (the run is smoke)';
  const missing = entry.needs.filter((c) => !run.capabilities.includes(c));
  if (missing.length > 0) return `not-run: missing ${missing.join(', ')}`;
  // A role matrix row needs only its own role's account.
  // Optional roles: the path that needs one ends not run (session() raises NoAccount).
  const roles = variant?.key === 'role' ? [variant.value as Role] : entry.roles.filter((r) => !entry.optional_roles?.includes(r));
  const noAccount = roles.filter((r) => !accountFor(secrets, r, browser));
  if (noAccount.length > 0) return `not-run: no account for ${noAccount.join(', ')} in ${browser}`;
  return undefined;
}
