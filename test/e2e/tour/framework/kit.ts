// Clients of the tour kit (ADR-0061, kit/README.md): the control API of the
// webhook stub and syslog sink (the profile's webhook_stub and siem_sink
// URLs), signed verdict pushes to the control plane (IF-9), and the echo
// target's helpers. The kit is a test fixture (test/e2e/cmd/tourkit).
import { execFile } from 'node:child_process';
import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { request, type APIRequestContext } from '@playwright/test';
import { stateDir, tourRoot } from './paths';
import type { ExistingApp, Profile } from './profile';

/**
 * Runs the profile's kit hook (kit_cmd, capability kit-hook) with a
 * subcommand and its arguments, from the tour's directory, and returns its
 * standard output. env adds variables for this call only, for values that
 * must not appear in a command line; input is written to its standard input
 * (which is otherwise closed at once). A failure carries the end of standard
 * error, which the hooks keep free of secrets. The hook gets the tour's
 * state directory as UXT_STATE_DIR.
 */
export function kitHook(
  profile: Pick<Profile, 'kit_cmd'>,
  args: string[],
  opts: { env?: Record<string, string>; timeoutMs?: number; input?: string } = {},
): Promise<string> {
  if (!profile.kit_cmd || profile.kit_cmd === 'none') return Promise.reject(new Error('the profile has no kit hook (kit_cmd)'));
  return new Promise((resolve, reject) => {
    const child = execFile(
      'sh',
      ['-c', `${profile.kit_cmd} "$@"`, 'kit-hook', ...args],
      { cwd: tourRoot, env: { ...process.env, UXT_STATE_DIR: stateDir, ...opts.env }, timeout: opts.timeoutMs ?? 360_000, maxBuffer: 1 << 20 },
      (err, stdout, stderr) => {
        if (err) reject(new Error(`kit hook ${args[0] ?? ''} failed: ${err.message.split('\n')[0]}; ${String(stderr).trim().slice(-400)}`));
        else resolve(String(stdout));
      },
    );
    child.stdin?.end(opts.input ?? '');
  });
}

/**
 * How long the registry lists a stopped data plane replica without a
 * successor as down: ReplicaRetention (15 minutes by default, ADR-0030),
 * plus a minute for the report interval.
 */
export const replicaRetentionMs = 16 * 60 * 1000;

/**
 * Data plane replicas that the kit hook removed (dataplane-remove, run-end)
 * less than replicaRetentionMs ago, by name, with the time of removal. The
 * hook records them in the state directory (removed-replicas); without a
 * kit hook or a record the map is empty.
 */
export function recentlyRemovedReplicas(now = Date.now()): Map<string, Date> {
  const out = new Map<string, Date>();
  let text = '';
  try {
    text = readFileSync(join(stateDir, 'removed-replicas'), 'utf8');
  } catch {
    return out;
  }
  for (const line of text.split('\n')) {
    const m = /^(\d+) (\S+)$/.exec(line.trim());
    if (!m) continue;
    const at = Number(m[1]) * 1000;
    if (now - at < replicaRetentionMs) out.set(m[2]!, new Date(at));
  }
  return out;
}

/** How the control plane reaches the kit's services (GET /info). */
export interface KitInfo {
  webhook_base_url: string;
  syslog: { host: string; port: number; transport: 'tcp_tls'; server_name: string };
}

/** One outbound webhook call the stub received. */
export interface HookCall {
  received_at: string;
  headers: Record<string, string>;
  body: {
    decision_id?: string;
    endpoint_id?: string;
    user?: { id?: string; idp_id?: string; subject?: string; display_name?: string };
    application?: { id?: string; name?: string };
    [k: string]: unknown;
  };
  /** The body exactly as received. */
  raw_body: string;
  answered: number;
}

export interface SyslogMessage {
  received_at: string;
  message: string;
}

export type HookVerdict = 'allow' | 'deny' | 'pending' | 'error';

/** The control API of the kit's in-cluster services. */
export class KitServices {
  private constructor(
    private readonly ctx: APIRequestContext,
    readonly base: string,
  ) {}

  /** Opens the control API at url (the profile's webhook_stub or siem_sink). */
  static async open(url: string): Promise<KitServices> {
    if (!url || url === 'none') throw new Error('the profile names no tour kit services');
    return new KitServices(await request.newContext(), url.replace(/\/+$/, ''));
  }

  private async json<T>(method: string, path: string, data?: unknown): Promise<T> {
    const res = await this.ctx.fetch(this.base + path, { method, data, failOnStatusCode: false, timeout: 15_000 });
    if (res.status() >= 300) throw new Error(`tour kit ${method} ${path}: HTTP ${res.status()} ${(await res.text()).slice(0, 200)}`);
    return res.status() === 204 ? (undefined as T) : ((await res.json()) as T);
  }

  info(): Promise<KitInfo> {
    return this.json('GET', '/info');
  }

  /** PEM of the CA that issued the stub's and the sink's certificates. */
  async ca(): Promise<string> {
    const res = await this.ctx.get(this.base + '/ca.pem', { timeout: 15_000 });
    if (res.status() !== 200) throw new Error(`tour kit GET /ca.pem: HTTP ${res.status()}`);
    return res.text();
  }

  /** Sets how the stub answers calls to hook key. */
  async setHook(key: string, verdict: HookVerdict, opts: { ttl?: number; reason?: string } = {}): Promise<void> {
    await this.json('PUT', `/hooks/${encodeURIComponent(key)}`, { verdict, ...opts });
  }

  async deleteHook(key: string): Promise<void> {
    await this.json('DELETE', `/hooks/${encodeURIComponent(key)}`);
  }

  async calls(key: string): Promise<HookCall[]> {
    return (await this.json<{ items: HookCall[] }>('GET', `/hooks/${encodeURIComponent(key)}/calls`)).items;
  }

  /** Syslog messages that contain every one of the strings, oldest first. */
  async messages(...contains: string[]): Promise<SyslogMessage[]> {
    const q = new URLSearchParams();
    for (const c of contains) q.append('contains', c);
    return (await this.json<{ items: SyslogMessage[] }>('GET', `/syslog/messages?${q.toString()}`)).items;
  }

  dispose(): Promise<void> {
    return this.ctx.dispose();
  }
}

/** A run-scoped HMAC secret for a webhook endpoint (at least 32 characters). */
export function webhookSecret(): string {
  return randomBytes(24).toString('hex');
}

/** The IF-9 signature value: v1= and the hex HMAC-SHA256 of the signed string (api/openapi/webhook.yaml). */
export function webhookSignature(secret: string, timestamp: string, deliveryId: string, body: string): string {
  return 'v1=' + createHmac('sha256', secret).update(`zeroray-webhook-v1\n${timestamp}\n${deliveryId}\n${body}`).digest('hex');
}

/** Whether a call the stub recorded carries a valid signature for secret. */
export function validCallSignature(call: HookCall, secret: string): boolean {
  const ts = call.headers['Zeroray-Webhook-Timestamp'] ?? '';
  const id = call.headers['Zeroray-Webhook-Id'] ?? '';
  const sig = call.headers['Zeroray-Webhook-Signature'] ?? '';
  return sig.split(' ').includes(webhookSignature(secret, ts, id, call.raw_body));
}

/**
 * Pushes a verdict to the control plane (POST /api/webhook/v1/verdicts on the
 * management listener, the profile's admin_url) as the external system
 * behind endpointId would, signed with the endpoint's secret.
 */
export async function pushVerdict(
  profile: Profile,
  endpointId: string,
  secret: string,
  push: { decision_id?: string; user?: { idp_id: string; subject: string }; verdict: 'allow' | 'deny'; ttl?: number; reason?: string },
): Promise<{ status: number; text: string }> {
  const body = JSON.stringify(push);
  const ts = String(Math.floor(Date.now() / 1000));
  const id = randomUUID();
  const ctx = await request.newContext({ ignoreHTTPSErrors: profile.tls_insecure || Boolean(profile.ca_file) });
  try {
    const res = await ctx.post(`${profile.admin_url}/api/webhook/v1/verdicts`, {
      data: body,
      headers: {
        'Content-Type': 'application/json',
        'Zeroray-Webhook-Endpoint': endpointId,
        'Zeroray-Webhook-Id': id,
        'Zeroray-Webhook-Timestamp': ts,
        'Zeroray-Webhook-Signature': webhookSignature(secret, ts, id, body),
      },
      failOnStatusCode: false,
    });
    // The response is unusable once the context is disposed: read it here.
    return { status: res.status(), text: (await res.text()).slice(0, 500) };
  } finally {
    await ctx.dispose();
  }
}

/** The profile's existing application that is the kit's echo target. */
export function echoApp(apps: ExistingApp[]): ExistingApp {
  const app = apps.find((a) => a.kit === 'echo');
  if (!app) throw new Error('the profile names no existing application with kit: echo');
  return app;
}

/** What the echo target saw of a request (GET /kit/echo.json). */
export interface Reflection {
  method: string;
  path: string;
  query: string;
  host: string;
  tls: boolean;
  headers: Record<string, string[]>;
}
