import { expect, feature } from '../../framework';

type Certificate = { id: string; name: string; source: string; status: string; not_after?: string | null };

feature('certificates.inventory', async ({ admin, step, notRun }) => {
  const a = await admin('auditor');
  const certs = await a.api.list<Certificate>('/certificates');
  if (certs.length === 0) notRun('the installation lists no certificates');
  await step(1, async () => {
    await a.ui.goto('/certificates');
    await a.ui.row(certs[0]!.name).first().click();
    await expect(a.page.getByTestId('detail-certificates')).toBeVisible();
  });
  await step('expect', async () => {
    await a.ui.goto('/certificates');
    for (const c of certs.slice(0, 20)) await expect(a.ui.row(c.name).first()).toBeVisible();
    const soon = Date.now() + 14 * 24 * 3600 * 1000;
    // Active means in use: status valid or expiring (IF-1 Certificate.status).
    const expiring = certs.filter((c) => (c.status === 'valid' || c.status === 'expiring') && c.not_after && Date.parse(c.not_after) < soon).map((c) => `${c.name} ${c.not_after}`);
    expect(expiring, 'active certificates expiring within 14 days').toEqual([]);
    expect((await a.api.get<Certificate>(`/certificates/${certs[0]!.id}`)).id).toBe(certs[0]!.id);
  });
});
