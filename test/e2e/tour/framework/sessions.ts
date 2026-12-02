// Sign-ins shared by the global setup and the test workers of one run: the
// storage state of each (browser, surface, account) is kept in the state
// directory (mode 0600) and removed at the end of the run.
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Browser, Role } from './catalogue';
import { signIn, type StorageState, type Surface } from './idp';
import { stateDir } from './paths';
import type { Profile } from './profile';
import { accountFor, type Account, type Secrets } from './secrets';

function dir(runId: string): string {
  return join(stateDir, 'sessions', runId);
}

export function dropSessions(runId: string): void {
  rmSync(dir(runId), { recursive: true, force: true });
}

export class NoAccount extends Error {}

/**
 * A session of role on surface. fresh: always a new sign-in that is not
 * shared, for features that end the session (logout, termination).
 */
export async function session(opts: {
  runId: string;
  role: Role;
  surface: Surface;
  browser: Browser;
  profile: Profile;
  secrets: Secrets;
  fresh?: boolean;
  /** Ignore a stored session (it ended). */
  renew?: boolean;
}): Promise<{ account: Account; state: StorageState; factor: string }> {
  const found = accountFor(opts.secrets, opts.role, opts.browser);
  if (!found) throw new NoAccount(`no account for ${opts.role} in ${opts.browser}`);
  const file = join(dir(opts.runId), `${opts.browser}-${opts.surface}-${found.key.replace(/[^a-z0-9@-]/gi, '_')}.json`);
  if (!opts.fresh && !opts.renew && existsSync(file)) {
    return { account: found.account, state: JSON.parse(readFileSync(file, 'utf8')) as StorageState, factor: 'cached' };
  }
  const result = await signIn({ browser: opts.browser, profile: opts.profile, account: found.account, surface: opts.surface });
  if (!opts.fresh) {
    mkdirSync(dir(opts.runId), { recursive: true, mode: 0o700 });
    writeFileSync(file, JSON.stringify(result.state), { mode: 0o600 });
    chmodSync(file, 0o600);
  }
  return { account: found.account, state: result.state, factor: result.factor };
}
