// kubernetes.operator-application (FR-ADM-08, FR-ACC-02, ADR-0085): an
// Application custom resource is published by the Kubernetes operator with
// its managed_by marker, shown as managed in the admin UI, opened by the
// allowed user through the portal, and removed from ZeroRay with the custom
// resource.
import { expect, feature } from '../../framework';
import { echoApp } from '../../framework/kit';
import { applyApplication, deleteObject, managedInUi, openFromLauncher, operatorTool, reference, waitGone, type ManagedApp } from './k8s';

feature('kubernetes.operator-application', async ({ admin, user, profile, apps, name, step, cleanup, info }) => {
  // Operator applies and resyncs can take minutes; the polls' own messages
  // must fire before the generic test timeout.
  info.setTimeout(12 * 60_000);
  const sys = await admin('system-admin');
  const crName = name('k8s-app');
  const slug = name('k8s-app');
  const id = await step(1, async () => {
    cleanup('delete the Application custom resource', () => deleteObject(profile, 'application', crName));
    return applyApplication(profile, crName, slug);
  });
  const app = await sys.api.get<ManagedApp>(`/applications/${id}`);
  const shown = await step(2, () => managedInUi(sys, app));
  const u = await user('user-allowed');
  const page = await step(3, () => openFromLauncher(u, app.name, app.hostname));
  await step(4, () => deleteObject(profile, 'application', crName));
  await step('expect', async () => {
    const ref = reference(app.managed_by?.id);
    expect(app.managed_by?.tool, 'managed_by.tool').toBe(operatorTool);
    expect(ref, `managed_by.id ${app.managed_by?.id ?? ''}`).toBeDefined();
    expect(ref!.kind).toBe('Application');
    expect(ref!.name).toBe(crName);
    expect(ref!.namespace, 'namespace of the custom resource').not.toBe('');
    expect(app.slug).toBe(slug);
    expect(app.policy_id, 'the example AccessPolicy is assigned').toBeTruthy();
    expect(app.ray_group_id).toBeTruthy();
    const group = await sys.api.get<{ managed_by?: { tool: string; id?: string } | null }>(`/ray-groups/${app.ray_group_id}`);
    expect(group.managed_by?.tool, 'the ray group is the example RayGroup').toBe(operatorTool);
    expect(shown.listCell).toContain(operatorTool);
    expect(shown.notice).toContain(operatorTool);
    expect(shown.notice).toContain(app.managed_by!.id!);
    expect(page).toContain(echoApp(apps('http', 'https')).expect ?? 'ZeroRay tour kit echo');
    await waitGone(sys.api, id);
    await expect.poll(async () => (await u.api.applications()).some((a) => a.id === id), { timeout: 30_000 }).toBe(false);
  });
});
