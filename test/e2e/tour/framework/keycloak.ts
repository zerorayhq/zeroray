// Keycloak admin REST client of the features that change the identity
// provider itself (capability keycloak-admin): group membership for
// login.groups-refresh, accounts that have never set up a second factor for
// login.first-sign-in-second-factor. The credential is keycloak_admin of the
// secrets file: on k3d a user of the test realm that holds only the
// realm-management roles for users and groups (bin/keycloak-accounts.py),
// elsewhere any Keycloak administrator. Its token comes from a password
// grant on the realm's admin-cli client; that is administration of the test
// identity provider, never a sign-in of a test account (those always run
// through the browser, framework/idp.ts).
//
// The requests go through Node's own HTTP client, not Playwright's: a
// Playwright request inside a test worker is recorded in the trace with its
// body, which would put the credential and the token into failure evidence.
//
// Everything a feature creates is named run-scoped (ctx.name) and removed by
// the feature's cleanup.
import { readFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type { Profile } from './profile';
import { loadSecrets, mask } from './secrets';
import { keycloakSweepable } from './sweep';

/** The admin URL prefix and the realm of a Keycloak issuer URL (https://host/realms/<realm>, also under a path prefix). */
export function realmOf(issuer: string): { prefix: string; realm: string } {
  const u = new URL(issuer);
  const m = /^(.*)\/realms\/([^/]+)\/?$/.exec(u.pathname);
  if (!m) throw new Error(`the identity provider issuer ${issuer} is not a Keycloak realm URL`);
  return { prefix: u.origin + m[1], realm: decodeURIComponent(m[2]!) };
}

interface Reply {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
}

function send(url: string, method: string, headers: Record<string, string>, body: string | undefined, tls: { insecure: boolean; ca?: string }): Promise<Reply> {
  const u = new URL(url);
  const lib = u.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = lib.request(
      u,
      {
        method,
        headers: body === undefined ? headers : { ...headers, 'Content-Length': String(Buffer.byteLength(body)) },
        timeout: 30_000,
        ...(u.protocol === 'https:' ? { rejectUnauthorized: !tls.insecure, ca: tls.ca } : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
        res.on('error', reject);
      },
    );
    req.on('timeout', () => req.destroy(new Error(`${method} ${u.origin}${u.pathname}: timeout`)));
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

export class KeycloakAdmin {
  private constructor(
    private readonly tls: { insecure: boolean; ca?: string },
    private readonly base: string,
    private readonly token: string,
  ) {}

  /** Signs the keycloak_admin credential in at the profile's identity provider. */
  static async connect(profile: Profile): Promise<KeycloakAdmin> {
    const secrets = loadSecrets();
    const cred = secrets.keycloak_admin;
    if (!cred) throw new Error('the secrets file has no keycloak_admin');
    const { prefix, realm } = realmOf(profile.idp_issuer);
    const tls = { insecure: profile.tls_insecure, ca: profile.ca_file ? readFileSync(profile.ca_file, 'utf8') : undefined };
    const form = new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username: cred.username, password: cred.password }).toString();
    const res = await send(
      `${prefix}/realms/${encodeURIComponent(cred.realm ?? realm)}/protocol/openid-connect/token`,
      'POST',
      { 'Content-Type': 'application/x-www-form-urlencoded' },
      form,
      tls,
    );
    if (res.status !== 200) throw new Error(`Keycloak admin sign-in refused: HTTP ${res.status} ${mask(res.body.slice(0, 200), secrets)}`);
    const token = (JSON.parse(res.body) as { access_token: string }).access_token;
    return new KeycloakAdmin(tls, `${prefix}/admin/realms/${encodeURIComponent(realm)}`, token);
  }

  private async call(method: string, path: string, body?: unknown, ok: number[] = [200, 201, 204]): Promise<{ status: number; location: string; json: unknown }> {
    const res = await send(
      this.base + path,
      method,
      { Authorization: `Bearer ${this.token}`, ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      body === undefined ? undefined : JSON.stringify(body),
      this.tls,
    );
    if (!ok.includes(res.status)) {
      // Keycloak's error bodies carry no request values; cut them short anyway.
      throw new Error(`Keycloak ${method} ${path.split('?')[0]}: HTTP ${res.status} ${mask(res.body.slice(0, 200), loadSecrets())}`);
    }
    const location = typeof res.headers.location === 'string' ? res.headers.location : '';
    return { status: res.status, location, json: res.body ? (JSON.parse(res.body) as unknown) : undefined };
  }

  private static idFrom(location: string): string {
    const id = location.split('/').pop() ?? '';
    if (!/^[0-9a-f-]{36}$/.test(id)) throw new Error(`Keycloak returned no ID (Location ${location})`);
    return id;
  }

  /** Creates a top-level group; returns its ID. */
  async createGroup(name: string): Promise<string> {
    return KeycloakAdmin.idFrom((await this.call('POST', '/groups', { name })).location);
  }

  async deleteGroup(id: string): Promise<void> {
    await this.call('DELETE', `/groups/${id}`, undefined, [204, 404]);
  }

  /** The ID of the user with exactly this user name. */
  async userId(username: string): Promise<string> {
    const found = (await this.call('GET', `/users?exact=true&username=${encodeURIComponent(username)}`)).json as { id: string; username: string }[];
    const user = found.find((u) => u.username === username.toLowerCase());
    if (!user) throw new Error(`Keycloak has no user ${username}`);
    return user.id;
  }

  async addToGroup(userId: string, groupId: string): Promise<void> {
    await this.call('PUT', `/users/${userId}/groups/${groupId}`);
  }

  async removeFromGroup(userId: string, groupId: string): Promise<void> {
    await this.call('DELETE', `/users/${userId}/groups/${groupId}`, undefined, [204, 404]);
  }

  /** Names of the user's groups. */
  async groupsOf(userId: string): Promise<string[]> {
    return ((await this.call('GET', `/users/${userId}/groups`)).json as { name: string }[]).map((g) => g.name);
  }

  /**
   * Creates an enabled user with a password and no second factor, in the
   * given top-level groups; returns its ID. The realm's flow makes the first
   * sign-in set up the second factor.
   */
  async createUser(username: string, password: string, groups: string[]): Promise<string> {
    const res = await this.call('POST', '/users', {
      username,
      email: `${username}@tour.zeroray.invalid`,
      emailVerified: true,
      firstName: 'Tour',
      lastName: 'first sign-in',
      enabled: true,
      groups: groups.map((g) => `/${g}`),
      credentials: [{ type: 'password', value: password, temporary: false }],
    });
    return KeycloakAdmin.idFrom(res.location);
  }

  async deleteUser(id: string): Promise<void> {
    await this.call('DELETE', `/users/${id}`, undefined, [204, 404]);
  }

  /**
   * Deletes run-scoped groups and users (uxt-<run>-…): those of runId, and
   * those of runs older than 24 hours. Returns how many it deleted.
   */
  async sweep(runId?: string): Promise<number> {
    let removed = 0;
    const groups = (await this.call('GET', '/groups?search=uxt-&max=500&briefRepresentation=true')).json as { id: string; name: string }[];
    for (const g of groups) {
      if (!keycloakSweepable(g.name, runId)) continue;
      await this.deleteGroup(g.id);
      removed++;
    }
    const users = (await this.call('GET', '/users?search=uxt-&max=500&briefRepresentation=true')).json as { id: string; username: string }[];
    for (const u of users) {
      if (!keycloakSweepable(u.username, runId)) continue;
      await this.deleteUser(u.id);
      removed++;
    }
    return removed;
  }
}
