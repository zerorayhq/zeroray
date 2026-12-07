import { expect, feature } from '../../framework';
import type { PortalMe } from '../../framework/api';
import { recordShortSession, recordedApp } from './recorded';

type Recording = { id: string; state: string; integrity: { verified: boolean | null; audit_event_id?: string | null }; started_at: string };

feature('recordings.find-and-replay', async ({ user, admin, apps, profile, step, since }) => {
  const app = recordedApp(apps('ssh', 'telnet', 'vnc', 'rdp'));
  const u = await user('user-allowed');
  const me = await u.api.me<PortalMe>();
  const appId = await step(1, () => recordShortSession(u, profile.portal_url, app));
  const auditor = await admin('auditor');
  let rec: Recording | undefined;
  await expect
    .poll(async () => {
      rec = (await auditor.api.list<Recording>('/recordings', { user_id: me.user.id, application_id: appId, from: since.toISOString() }))[0];
      return rec?.state;
    }, { timeout: 120_000, intervals: [2_000] })
    .toBe('complete');
  await step(2, async () => {
    await auditor.ui.goto('/recordings');
    await auditor.page.getByTestId('filter-user_id').fill(me.user.id);
    await auditor.page.getByTestId('apply-filters').click();
    await auditor.ui.settled();
    await auditor.ui.goto(`/recordings/${rec!.id}`);
    await expect(auditor.page.getByTestId('detail-recordings')).toBeVisible();
  });
  await step(3, async () => {
    await auditor.page.getByTestId('replay-start').click();
    await expect(auditor.page.getByTestId('player-canvas')).toBeVisible({ timeout: 60_000 });
    await auditor.page.getByTestId('player-play').click();
    await auditor.page.waitForTimeout(2_000);
  });
  await step(4, async () => {
    const download = auditor.page.waitForEvent('download', { timeout: 60_000 }).catch(() => undefined);
    await auditor.page.getByTestId('export').click();
    await download;
    await expect(auditor.page.getByTestId('export-error')).toHaveCount(0);
  });
  await step('expect', async () => {
    // The replay start and the export each checked every chunk hash against
    // the audit chain; the result of the last check is stored with the
    // recording and returned as integrity.verified (FR-REC-03, issue #218).
    const stored = await auditor.api.get<Recording>(`/recordings/${rec!.id}`);
    expect(stored.integrity.verified, 'stored result of the last integrity check').toBe(true);
    expect(stored.integrity.audit_event_id, 'audit entry that anchors the chunk hashes').toBeTruthy();
    const listed = (await auditor.api.list<Recording>('/recordings', { user_id: me.user.id, application_id: appId, from: since.toISOString() })).find((r) => r.id === rec!.id);
    expect(listed?.integrity.verified, 'stored integrity result in the list').toBe(true);
    const exported = await auditor.api.raw('POST', `/recordings/${rec!.id}:export`, { headers: { Accept: 'application/octet-stream, application/problem+json' } });
    expect(exported.status(), `export with integrity check: ${exported.status() === 200 ? '' : await exported.text()}`).toBe(200);
    expect((await exported.body()).length, 'exported bytes').toBeGreaterThan(0);
    const drawn = await auditor.page.getByTestId('player-canvas').evaluate((c) => {
      const canvas = c as HTMLCanvasElement;
      const data = canvas.getContext('2d')?.getImageData(0, 0, canvas.width, canvas.height).data;
      return data ? data.some((v, i) => i % 4 !== 3 && v !== 0) : false;
    });
    expect(drawn, 'the player canvas shows pixels').toBe(true);
    await expect
      .poll(async () => (await auditor.api.auditSince(since, { target_id: rec!.id })).map((e) => e.action).join(' '), { timeout: 30_000 })
      .toMatch(/replay.*export|export.*replay/i);
  });
});
