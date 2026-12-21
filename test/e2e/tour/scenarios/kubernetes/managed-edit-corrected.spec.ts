// kubernetes.managed-edit-corrected (FR-ADM-08, FR-ADM-03, ADR-0085 owner
// decision 1 and decision 6): the admin UI explains where an
// operator-managed application is declared, changes it only after the
// warning, and the operator writes the declared state back at its next
// sync with the Event DriftCorrected.
import { expect, feature } from '../../framework';
import { applyApplication, deleteObject, events, operatorTool, reference, type ManagedApp } from './k8s';

feature('kubernetes.managed-edit-corrected', async ({ admin, profile, name, step, since, cleanup, info }) => {
  // Operator applies and resyncs can take minutes; the polls' own messages
  // must fire before the generic test timeout.
  info.setTimeout(12 * 60_000);
  const sys = await admin('system-admin');
  const crName = name('k8s-drift');
  const id = await step(1, async () => {
    cleanup('delete the Application custom resource', () => deleteObject(profile, 'application', crName));
    return applyApplication(profile, crName, name('k8s-drift'));
  });
  const declared = await sys.api.get<ManagedApp>(`/applications/${id}`);
  const help = await step(2, async () => {
    await sys.ui.goto(`/applications/${id}`);
    const notice = await sys.page.getByTestId('managed-notice').innerText();
    const text = await sys.page.getByTestId('managed-help').innerText();
    return { notice, text };
  });
  const edited = await step(3, async () => {
    await sys.ui.fill('name', `${crName}-edited`);
    const warning = await sys.ui.saveToWarning();
    await sys.ui.confirmWarning();
    // The operator may already have corrected the name when it is read
    // back, so the stored change is checked in the audit log.
    let stored = false;
    await expect
      .poll(async () => {
        const audit = await sys.api.auditSince(since, { target_id: id, class: 'admin' });
        return (stored = audit.some((e) => JSON.stringify(e.details ?? {}).includes(`${crName}-edited`)));
      }, { timeout: 30_000 })
      .toBe(true);
    return { warning, stored };
  });
  const corrected = await step(4, async () => {
    // The operator checks every custom resource at its resync period (one
    // minute on k3d, ten by default); allow for two periods and the retry.
    await expect
      .poll(async () => (await sys.api.get<ManagedApp>(`/applications/${id}`)).name, { timeout: 240_000, intervals: [5_000] })
      .toBe(declared.name);
    let reasons: string[] = [];
    await expect.poll(async () => (reasons = await events(profile, 'application', crName)), { timeout: 60_000, intervals: [3_000] }).toContain('DriftCorrected');
    return { app: await sys.api.get<ManagedApp>(`/applications/${id}`), reasons };
  });
  await step('expect', async () => {
    const ref = reference(declared.managed_by?.id);
    expect(declared.managed_by?.tool).toBe(operatorTool);
    expect(ref?.name).toBe(crName);
    expect(help.notice).toContain(operatorTool);
    expect(help.text, 'help names the custom resource').toContain('Application');
    expect(help.text).toContain(crName);
    expect(help.text).toContain(ref!.namespace);
    expect(edited.warning).toContain(operatorTool);
    expect(edited.stored, 'the confirmed change is stored and audited').toBe(true);
    expect(corrected.app.name, 'the operator wrote the declared name back').toBe(declared.name);
    expect(corrected.app.managed_by, 'the marker is unchanged').toEqual(declared.managed_by);
    expect(corrected.reasons).toContain('DriftCorrected');
  });
});
