// Run-scoped rays of the tour kit (capabilities kit-hook and kit-ray): a ray group, an
// enrollment token and a ray container that the profile's kit hook starts
// with that token (kit/k3d-hook.sh ray-start), next to the container's own
// sample web target target-web:8080 (traefik/whoami, which names its
// container in every answer). The token reaches the hook through the
// environment only and is masked in the tour's output.
import { expect } from '@playwright/test';
import type { AdminApi } from '../../framework/api';
import { kitHook } from '../../framework/kit';
import type { Profile } from '../../framework/profile';
import { addMask } from '../../framework/secrets';

export interface Ray {
  id: string;
  name: string;
  hostname?: string;
  state: string;
  ray_group_id: string;
  version?: string;
  last_seen_at?: string | null;
  enrolled_at?: string;
  certificate?: { serial: string; not_after: string; renew_after?: string };
  tunnels?: { dataplane_replica: string; connected_since: string }[];
  revoked_at?: string | null;
}

export interface EnrollmentToken {
  id: string;
  state: string;
  use_count: number;
}

/** The sample web target next to every kit ray. */
export const kitTarget = { host: 'target-web', port: 8080 };

export async function createGroup(api: AdminApi, name: string, cleanup: (label: string, fn: () => Promise<void>) => void): Promise<string> {
  const group = await api.create<{ id: string }>('/ray-groups', { name });
  cleanup('delete ray group', () => api.remove(`/ray-groups/${group.id}`));
  return group.id;
}

/**
 * Issues a one-time ray enrollment token for group; returns its ID, value
 * and CA fingerprints (public, ADR-0094).
 */
export async function issueToken(api: AdminApi, group: string, description: string): Promise<{ id: string; token: string; caFingerprints: string[] }> {
  const t = await api.create<{ id: string; token: string; ca_fingerprints?: string[] }>('/enrollment-tokens', { kind: 'ray', ray_group_id: group, description });
  addMask(t.token);
  return { id: t.id, token: t.token, caFingerprints: t.ca_fingerprints ?? [] };
}

/**
 * Starts the kit ray container name with token; registers its removal.
 * With pin the ray gets those CA fingerprints
 * (ZERORAY_ENROLLMENT_CA_FINGERPRINTS) and pins them at enrollment.
 */
export async function startContainer(
  profile: Profile,
  name: string,
  token: string,
  cleanup: (label: string, fn: () => Promise<void>) => void,
  pin: string[] = [],
): Promise<void> {
  cleanup(`remove ray container ${name}`, async () => void (await kitHook(profile, ['ray-stop', name])));
  const env: Record<string, string> = { UXT_KIT_ENROLLMENT_TOKEN: token };
  if (pin.length > 0) env.UXT_KIT_CA_FINGERPRINTS = pin.join(',');
  await kitHook(profile, ['ray-start', name], { env });
}

/** Rays of group. */
export function raysOf(api: AdminApi, group: string): Promise<Ray[]> {
  return api.list<Ray>('/rays', { ray_group_id: group });
}

/** Waits until group has n online rays with a tunnel and returns them. */
export async function waitOnline(api: AdminApi, group: string, n = 1, timeout = 90_000): Promise<Ray[]> {
  let online: Ray[] = [];
  await expect
    .poll(
      async () => {
        online = (await raysOf(api, group)).filter((r) => r.state === 'online' && (r.tunnels?.length ?? 0) > 0);
        return online.length;
      },
      { timeout, intervals: [1_000], message: `online rays with a tunnel in the run-scoped group` },
    )
    .toBeGreaterThanOrEqual(n);
  return online;
}

/** Tunnels each kit ray keeps open (ZERORAY_RAY_TUNNELS default, section 5.5). */
export const kitRayTunnels = 2;

/**
 * Waits until group has n online rays and each of them holds tunnels to
 * min(online data plane replicas, kitRayTunnels) distinct replicas, and
 * returns them. A replica balances a group's new streams only across the
 * rays it holds a tunnel to (section 5.4; it relays only when it holds
 * none), and the ray spreads its tunnels over the replicas (ADR-0080),
 * which can take a few redials after it comes online. With at most
 * kitRayTunnels replicas this means every ray is reachable from every
 * replica; with more, it cannot be, which is logged.
 */
export async function waitOnEveryReplica(api: AdminApi, group: string, n = 1, timeout = 120_000): Promise<Ray[]> {
  let online: Ray[] = [];
  let missing = '';
  let replicas: string[] = [];
  let polls = 0;
  let lastError = '';
  // expect.poll formats its message once, before the first poll, so the
  // state of the last poll is reported here instead.
  const poll = expect
    .poll(
      async () => {
        polls++;
        let reps: string[];
        let rays: Ray[];
        try {
          reps = (await api.list<{ name: string; state: string }>('/dataplanes')).filter((d) => d.state === 'online').map((d) => d.name);
          rays = (await raysOf(api, group)).filter((r) => r.state === 'online');
        } catch (e) {
          lastError = String(e);
          throw e;
        }
        lastError = '';
        // All of one poll's state is kept together, for the timeout report.
        replicas = reps;
        online = rays;
        const need = Math.min(replicas.length, kitRayTunnels);
        const gaps = online.flatMap((r) => {
          const held = new Set((r.tunnels ?? []).map((t) => t.dataplane_replica).filter((d) => replicas.includes(d)));
          return held.size < need ? [`${r.name} on ${[...held].sort().join(', ') || 'no online replica'} (needs ${need})`] : [];
        });
        missing = gaps.join('; ');
        return replicas.length > 0 && online.length >= n && gaps.length === 0;
      },
      { timeout, intervals: [1_000], message: `online rays of the run-scoped group with tunnels to min(online data plane replicas, ${kitRayTunnels}) distinct replicas` },
    )
    .toBe(true);
  try {
    await poll;
  } catch (err) {
    const state = online.map((r) => `${r.name}: ${(r.tunnels ?? []).map((t) => `${t.dataplane_replica} since ${t.connected_since}`).join(', ') || 'no tunnels'}`).join('; ');
    throw new Error(
      `last complete of ${polls} polls: online replicas [${[...replicas].sort().join(', ')}], ${online.length} of ${n} rays online` +
        `${missing ? `, missing: ${missing}` : ''}; tunnels: ${state || 'none'}` +
        `${lastError ? `\nthe last poll failed: ${lastError}` : ''}\n${(err as Error).message}`,
      { cause: err },
    );
  }
  if (replicas.length > kitRayTunnels) {
    console.log(`tour: ${replicas.length} online data plane replicas, more than the ${kitRayTunnels} tunnels per ray; a replica may not reach every ray of the group`);
  }
  return online;
}

/** Registers revoking and deleting every ray of group (before the group itself goes). */
export function cleanupRays(api: AdminApi, group: string, cleanup: (label: string, fn: () => Promise<void>) => void): void {
  cleanup('revoke and delete the rays of the group', async () => {
    for (const r of await raysOf(api, group)) {
      if (r.state !== 'revoked') await api.raw('POST', `/rays/${r.id}:revoke`, { body: { reason: 'Feature tour cleanup.' } });
      await api.remove(`/rays/${r.id}`);
    }
  });
}

/** An HTTP application on the kit ray's sample target in group; returns its ID and host name. */
export async function webApp(api: AdminApi, group: string, name: string, cleanup: (label: string, fn: () => Promise<void>) => void): Promise<{ id: string; hostname: string }> {
  const app = await api.create<{ id: string; hostname: string }>('/applications', {
    name,
    slug: name,
    protocol: 'http',
    ray_group_id: group,
    enabled: true,
    target: kitTarget,
    http: { identity_headers: false },
  });
  cleanup('delete application', () => api.remove(`/applications/${app.id}`));
  return { id: app.id, hostname: app.hostname ?? (await api.get<{ hostname: string }>(`/applications/${app.id}`)).hostname };
}
