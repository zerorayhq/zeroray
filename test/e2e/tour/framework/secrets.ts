// Secrets (UXT_SECRETS_FILE, schema/secrets.schema.json): test accounts by
// role, optional Keycloak admin and break-glass credentials. Read once, never
// logged, never written to reports, results or screenshots.
//
// A role resolves per browser: "<role>@<browser>" when present (for example a
// TOTP account for Firefox, which has no virtual authenticator), else
// "<role>".
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parse } from 'yaml';
import type { Browser, Role } from './catalogue';
import { stateDir } from './paths';

export interface WebAuthnCredential {
  /** Credential ID, base64 or base64url. */
  credential_id: string;
  /** PKCS#8 private key (DER, base64) of the credential. */
  private_key: string;
  /** Relying party ID: the identity provider's host name. */
  rp_id: string;
  /** User handle (base64 or base64url); set for discoverable credentials. */
  user_handle?: string;
  sign_count?: number;
}

export interface Account {
  username: string;
  password: string;
  webauthn?: WebAuthnCredential;
  /** Base32 TOTP seed. */
  totp_seed?: string;
}

export interface Secrets {
  accounts: Partial<Record<string, Account>>;
  keycloak_admin?: { username: string; password: string; realm?: string };
  break_glass?: { username: string; password: string; totp_seed: string };
  /** Account on the existing remote applications' targets (capability target-account). */
  remote_target?: { username: string; password: string };
}

let cached: Secrets | undefined;

export function loadSecrets(env: NodeJS.ProcessEnv = process.env): Secrets {
  if (cached) return cached;
  const path = env.UXT_SECRETS_FILE;
  if (!path) throw new Error('UXT_SECRETS_FILE is not set: the tour needs test accounts (schema/secrets.schema.json)');
  if (!existsSync(path)) throw new Error('UXT_SECRETS_FILE points to a file that does not exist');
  const doc = parse(readFileSync(path, 'utf8')) as Secrets;
  if (!doc || typeof doc !== 'object' || !doc.accounts) throw new Error('secrets file: "accounts" missing');
  for (const [key, a] of Object.entries(doc.accounts)) {
    if (!a?.username || !a.password) throw new Error(`secrets file: account ${key} needs username and password`);
  }
  cached = doc;
  return doc;
}

/** The account that plays role in browser, or undefined when the secrets have none. */
export function accountFor(s: Secrets, role: Role, browser: Browser): { key: string; account: Account } | undefined {
  for (const key of [`${role}@${browser}`, role]) {
    const account = s.accounts[key];
    if (account) return { key, account };
  }
  return undefined;
}

/** Engines with a virtual authenticator (Chrome DevTools Protocol). */
export function hasVirtualAuthenticator(browser: Browser): boolean {
  return browser === 'chrome' || browser === 'edge';
}

/** Passwords of accounts that features created at run time (framework/keycloak.ts), masked like the secrets file's. */
const runtimeMasks: string[] = [];

export function addMask(value: string): void {
  if (value && !runtimeMasks.includes(value)) runtimeMasks.push(value);
}

/** Values to mask wherever text leaves the run (errors, logs). */
export function secretValues(s: Secrets): string[] {
  const out: string[] = [...runtimeMasks];
  for (const a of Object.values(s.accounts)) {
    if (!a) continue;
    out.push(a.password);
    if (a.totp_seed) out.push(a.totp_seed);
    if (a.webauthn) out.push(a.webauthn.private_key);
  }
  if (s.keycloak_admin) out.push(s.keycloak_admin.password);
  if (s.break_glass) out.push(s.break_glass.password, s.break_glass.totp_seed);
  if (s.remote_target) out.push(s.remote_target.password);
  out.push(...enrolledSecrets());
  return out.filter((v) => v && v.length >= 4);
}

/** TOTP seeds and security key private keys the tour enrolled itself (state directory). */
function enrolledSecrets(): string[] {
  const out: string[] = [];
  try {
    const totp = join(stateDir, 'totp.env');
    if (existsSync(totp)) {
      for (const line of readFileSync(totp, 'utf8').split('\n')) {
        const t = line.trim();
        const i = t.indexOf('=');
        if (t && !t.startsWith('#') && i > 0) out.push(t.slice(i + 1));
      }
    }
    const keys = join(stateDir, 'webauthn.json');
    if (existsSync(keys)) {
      for (const c of Object.values(JSON.parse(readFileSync(keys, 'utf8')) as Record<string, WebAuthnCredential>)) out.push(c.private_key);
    }
  } catch {
    // An unreadable state file leaves only the secrets file's values to mask.
  }
  return out;
}

export function mask(text: string, s: Secrets | undefined): string {
  if (!s) return text;
  let out = text;
  for (const v of secretValues(s)) out = out.split(v).join('***');
  return out;
}
