import { expect, feature } from '../../framework';
import type { AuditEvent, PortalMe } from '../../framework/api';
import { application, firstHttpApp } from '../http-publishing/apps';

feature('audit.access-trail', async ({ user, admin, apps, step, since }) => {
  const app = firstHttpApp(apps('http', 'https'));
  const auditor = await admin('auditor');
  const stored = await application(auditor.api, app.name);
  const allowed = await user('user-allowed');
  const denied = await user('user-denied');
  const allowedMe = await allowed.api.me<PortalMe>();
  const deniedMe = await denied.api.me<PortalMe>();
  await step(1, async () => {
    await expect(async () => {
      await allowed.page.goto(`https://${stored.hostname}/`, { waitUntil: 'domcontentloaded' });
      expect(new URL(allowed.page.url()).hostname).toBe(stored.hostname);
      expect(allowed.page.url()).not.toContain('/.zeroray/');
    }).toPass({ timeout: 60_000 });
    await denied.page.goto(`https://${stored.hostname}/`, { waitUntil: 'domcontentloaded' });
    await expect(denied.page).toHaveURL(/\/\.zeroray\/denied/);
  });
  const find = async (userId: string) =>
    (await auditor.api.auditSince(since, { class: 'access', target_id: stored.id, actor_id: userId }))[0] as AuditEvent | undefined;
  let allowEvent: AuditEvent | undefined;
  let denyEvent: AuditEvent | undefined;
  await expect
    .poll(async () => {
      allowEvent = await find(allowedMe.user.id);
      denyEvent = await find(deniedMe.user.id);
      return Boolean(allowEvent && denyEvent);
    }, { timeout: 60_000, intervals: [2_000] })
    .toBe(true);
  await step(2, async () => {
    await auditor.ui.goto('/audit-events');
    await auditor.page.getByTestId('filter-class').selectOption('access');
    await auditor.page.getByTestId('apply-filters').click();
    await auditor.ui.settled();
    await auditor.ui.goto(`/audit-events/${denyEvent!.id}`);
    await expect(auditor.page.getByTestId('detail-audit-events')).toBeVisible();
  });
  await step('expect', async () => {
    expect(allowEvent!.outcome).not.toBe(denyEvent!.outcome);
    await expect(auditor.page.getByTestId('audit-json')).toContainText(denyEvent!.id);
    await expect(auditor.page.getByTestId('audit-json')).toContainText(stored.id);
  });
});
