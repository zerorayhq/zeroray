// Helpers of the SIEM delivery features: a run-scoped syslog destination
// that points at the tour kit's sink, access events to look for, and the
// parsing of what arrived (api/spec/audit-cef-mapping.md).
import { expect } from '@playwright/test';
import type { AdminActor, UserActor } from '../../framework';
import type { AuditEvent, PortalMe } from '../../framework/api';
import type { KitServices } from '../../framework/kit';

/** Creates an enabled TLS syslog destination for the kit's sink in the admin UI; returns its ID. */
export async function sinkDestination(a: AdminActor, kit: KitServices, name: string, format: 'cef' | 'kv'): Promise<string> {
  const info = await kit.info();
  return a.ui.create('siem-destinations', {
    name,
    enabled: true,
    host: info.syslog.host,
    port: String(info.syslog.port),
    transport: info.syslog.transport,
    format,
    'tls.server_name': info.syslog.server_name,
    'tls.ca_bundle_pem': await kit.ca(),
  });
}

/**
 * Opens the application at host as u until the application itself answers.
 * The application host's cookies are dropped first: a grant cookie left by
 * an earlier feature would let the data plane answer without a new policy
 * decision, so no access event would be written during this feature.
 */
export async function openApp(u: UserActor, host: string): Promise<void> {
  await u.page.context().clearCookies({ domain: host });
  await expect(async () => {
    await u.page.goto(`https://${host}/`, { waitUntil: 'domcontentloaded' });
    expect(new URL(u.page.url()).hostname).toBe(host);
    expect(u.page.url()).not.toContain('/.zeroray/');
  }).toPass({ timeout: 90_000 });
}

/** Lets u try the application at host and expects the denied page. */
export async function refuseApp(u: UserActor, host: string): Promise<void> {
  await u.page.goto(`https://${host}/`, { waitUntil: 'domcontentloaded' });
  await expect(u.page).toHaveURL(/\/\.zeroray\/denied/, { timeout: 30_000 });
}

/** The newest access event of the user for the application since an instant, once it is there. */
export async function accessEvent(a: AdminActor, since: Date, appId: string, u: UserActor): Promise<AuditEvent> {
  const me = await u.api.me<PortalMe>();
  let found: AuditEvent | undefined;
  await expect
    .poll(async () => {
      found = (await a.api.auditSince(since, { class: 'access', target_id: appId, actor_id: me.user.id }))[0];
      return Boolean(found);
    }, { timeout: 60_000, intervals: [2_000] })
    .toBe(true);
  return found!;
}

/**
 * Waits until the sink holds a message containing every string; returns it.
 * On a timeout the error names the destination's delivery state and what
 * the sink holds for each string alone, so a slow export, a delivery error
 * and a format mismatch can be told apart.
 */
export async function received(kit: KitServices, a: AdminActor, destinationId: string, ...contains: string[]): Promise<string> {
  let msg = '';
  try {
    await expect
      .poll(async () => {
        msg = (await kit.messages(...contains))[0]?.message ?? '';
        return msg !== '';
      }, { timeout: 60_000, intervals: [2_000] })
      .toBe(true);
  } catch (err) {
    const dest = await a.api.get<{ delivery?: unknown }>(`/siem-destinations/${destinationId}`).catch((e: unknown) => ({ delivery: String(e) }));
    const partial = await Promise.all(contains.map(async (c) => `${c}: ${(await kit.messages(c)).length}`));
    throw new Error(
      `no syslog message with ${contains.join(' and ')} within 60 s; destination delivery ${JSON.stringify(dest.delivery ?? null)}; messages per string ${partial.join(', ')}`,
      { cause: err },
    );
  }
  return msg;
}

/** The CEF extension of an RFC 5424 message as key/value pairs (CEF escapes \\= and \\\\). */
export function cefExtension(message: string): Record<string, string> {
  const at = message.indexOf('CEF:0|');
  if (at < 0) throw new Error(`not a CEF message: ${message.slice(0, 200)}`);
  // Seven unescaped pipes end the CEF header.
  let i = at;
  for (let pipes = 0; pipes < 7 && i < message.length; i++) {
    if (message[i] === '\\') i++;
    else if (message[i] === '|') pipes++;
  }
  const ext = message.slice(i);
  const out: Record<string, string> = {};
  const keys = [...ext.matchAll(/(?:^| )([A-Za-z0-9]+)=/g)].filter((m) => m.index === 0 || ext[m.index! - 1] !== '\\');
  keys.forEach((m, k) => {
    const start = m.index! + m[0].length;
    const end = k + 1 < keys.length ? keys[k + 1]!.index! : ext.length;
    out[m[1]!] = unescapeValue(ext.slice(start, end));
  });
  return out;
}

/** The key="value" pairs of a key-value message (api/spec/audit-cef-mapping.md section 5). */
export function kvPairs(message: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of message.matchAll(/(?:^| )([a-z_.]+)="((?:[^"\\]|\\.)*)"/g)) {
    out[m[1]!] = unescapeValue(m[2]!);
  }
  return out;
}

const escapes: Record<string, string> = { n: '\n', r: '\r', t: '\t' };

/** Undoes the backslash escapes of CEF extension and key-value values in one pass. */
function unescapeValue(v: string): string {
  return v.replace(/\\(.)/g, (_, c: string) => escapes[c] ?? c);
}

/** A string member of an audit event along a dotted path. */
export function field(ev: AuditEvent, path: string): string | undefined {
  let v: unknown = ev;
  for (const p of path.split('.')) v = v && typeof v === 'object' ? (v as Record<string, unknown>)[p] : undefined;
  return typeof v === 'string' ? v : undefined;
}
