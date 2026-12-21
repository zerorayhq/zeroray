// Helpers of the kubernetes area (ADR-0085, FR-ADM-08, FR-ADM-09): the kit
// hook's k8s-* commands (kit/k3d-hook.sh) apply run-scoped custom resources
// and Ingresses in the namespace of the operator examples
// (deploy/kubernetes/operator), which deploy/ci/k3d-operator.sh leaves
// installed for the tour (capability kubernetes-operator).
import { expect } from '@playwright/test';
import type { AdminActor, Profile } from '../../framework';
import type { AdminApi, Item } from '../../framework/api';
import { kitHook } from '../../framework/kit';

export const operatorTool = 'kubernetes-operator';

export interface Marker {
  tool: string;
  id?: string;
}

export interface ManagedApp extends Item {
  name: string;
  slug: string;
  hostname: string;
  ray_group_id: string;
  policy_id?: string | null;
  managed_by?: Marker | null;
}

/** Parts of the operator's reference <instance>/<namespace>/<Kind>/<name>. */
export function reference(id: string | undefined): { instance: string; namespace: string; kind: string; name: string } | undefined {
  const parts = (id ?? '').split('/');
  if (parts.length !== 4) return undefined;
  const [instance, namespace, kind, name] = parts as [string, string, string, string];
  return { instance, namespace, kind, name };
}

/** The base domain of the installation (GET /settings). */
export async function baseDomain(api: AdminApi): Promise<string> {
  const s = await api.get<{ base_domain?: string }>('/settings');
  const base = (s.base_domain ?? '').replace(/\.$/, '').toLowerCase();
  if (!base) throw new Error('the settings have no base_domain');
  return base;
}

/** Applies a run-scoped Application custom resource and returns its .status.id once it is Ready. */
export async function applyApplication(profile: Profile, name: string, slug: string): Promise<string> {
  const id = (await kitHook(profile, ['k8s-application', name, slug])).trim();
  if (!/^[0-9a-f-]{36}$/.test(id)) throw new Error(`Application ${name} reports no resource ID (${id.slice(0, 80)})`);
  return id;
}

export async function deleteObject(profile: Profile, kind: 'application' | 'ingress', name: string): Promise<void> {
  await kitHook(profile, ['k8s-delete', kind, name]);
}

/** Reasons of the Events about a custom resource or an Ingress. */
export async function events(profile: Profile, kind: 'application' | 'ingress', name: string, type?: 'Normal' | 'Warning'): Promise<string[]> {
  const out = await kitHook(profile, ['k8s-events', kind, name, ...(type ? [type] : [])]);
  return out.split('\n').map((l) => l.trim()).filter(Boolean);
}

/** Waits until the Admin API answers 404 for the application. */
export async function waitGone(api: AdminApi, id: string): Promise<void> {
  await expect.poll(async () => (await api.raw('GET', `/applications/${id}`)).status(), { timeout: 120_000, intervals: [3_000] }).toBe(404);
}

/** Opens the application from the allowed user's launcher and returns the page text on its own host. */
export async function openFromLauncher(u: { ui: { launcher(): Promise<void>; tile(name: string): import('@playwright/test').Locator }; page: import('@playwright/test').Page }, name: string, hostname: string): Promise<string> {
  await expect(async () => {
    await u.ui.launcher();
    await u.ui.tile(name).first().click();
    await u.page.waitForURL((url) => url.hostname === hostname, { timeout: 20_000 });
    expect(u.page.url()).not.toContain('/.zeroray/');
  }).toPass({ timeout: 120_000 });
  return u.page.locator('body').innerText();
}

/** The text of the managed notice and of the list cell of an application in the admin UI. */
export async function managedInUi(sys: AdminActor, app: ManagedApp): Promise<{ listCell: string; notice: string }> {
  await sys.ui.goto(`/applications?q=${encodeURIComponent(app.name)}`);
  const row = await sys.ui.findRow(app.name);
  const listCell = await row.getByTestId('managed-by').innerText();
  await sys.ui.goto(`/applications/${app.id}`);
  const notice = await sys.page.getByTestId('managed-notice').innerText();
  return { listCell, notice };
}
