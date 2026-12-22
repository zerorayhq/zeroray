// kubernetes.ingress-application (FR-ADM-09, FR-ACC-02, FR-POL-01,
// ADR-0085 decision 11): a stock Ingress of class zeroray becomes a
// generated Application that the operator publishes at <slug>.<base
// domain>; the allowed user opens it; an Ingress without the policy
// annotation is rejected with an Event and publishes nothing; deleting the
// Ingress unpublishes the application.
import { expect, feature } from '../../framework';
import { kitHook, echoApp } from '../../framework/kit';
import { baseDomain, deleteObject, events, managedInUi, openFromLauncher, operatorTool, reference, waitGone, type ManagedApp } from './k8s';

feature('kubernetes.ingress-application', async ({ admin, user, profile, apps, name, step, cleanup, info }) => {
  // Operator applies and resyncs can take minutes; the polls' own messages
  // must fire before the generic test timeout.
  info.setTimeout(12 * 60_000);
  const sys = await admin('system-admin');
  const base = await baseDomain(sys.api);
  const ingress = name('k8s-ing');
  const slug = name('k8s-ing');
  const open = name('k8s-nopol');
  const generated = await step(1, async () => {
    cleanup('delete the Ingress', () => deleteObject(profile, 'ingress', ingress));
    await kitHook(profile, ['k8s-ingress', ingress, `${slug}.${base}`, 'engineering']);
    const [cr, id] = (await kitHook(profile, ['k8s-ingress-app', ingress])).trim().split(/\s+/);
    if (!cr || !id) throw new Error(`Ingress ${ingress} reports no generated Application`);
    return { cr, id };
  });
  const app = await sys.api.get<ManagedApp>(`/applications/${generated.id}`);
  const shown = await step(2, () => managedInUi(sys, app));
  const u = await user('user-allowed');
  const page = await step(3, () => openFromLauncher(u, app.name, app.hostname));
  const rejected = await step(4, async () => {
    cleanup('delete the Ingress without a policy', () => deleteObject(profile, 'ingress', open));
    await kitHook(profile, ['k8s-ingress', open, `${open}.${base}`, '']);
    let reasons: string[] = [];
    await expect
      .poll(async () => (reasons = await events(profile, 'ingress', open, 'Warning')), { timeout: 120_000, intervals: [3_000] })
      .toContain('RejectedPolicy');
    const published = (await sys.api.list<ManagedApp>('/applications')).filter((a) => a.slug === open);
    return { reasons, published };
  });
  await step(5, async () => {
    await deleteObject(profile, 'ingress', ingress);
    await deleteObject(profile, 'ingress', open);
  });
  await step('expect', async () => {
    const ref = reference(app.managed_by?.id);
    expect(app.managed_by?.tool).toBe(operatorTool);
    expect(ref?.kind).toBe('Application');
    expect(ref?.name).toBe(generated.cr);
    expect(generated.cr).toBe(`${ingress}-${slug}`);
    expect(app.slug).toBe(slug);
    expect(app.hostname).toBe(`${slug}.${base}`);
    expect(app.policy_id, 'the policy of the annotation is assigned').toBeTruthy();
    expect(shown.listCell).toContain(operatorTool);
    expect(shown.notice).toContain(app.managed_by!.id!);
    expect(page).toContain(echoApp(apps('http', 'https')).expect ?? 'ZeroRay tour kit echo');
    expect(rejected.reasons).toContain('RejectedPolicy');
    expect(rejected.published.map((a) => a.id), 'applications published by the Ingress without a policy').toEqual([]);
    await waitGone(sys.api, generated.id);
  });
});
