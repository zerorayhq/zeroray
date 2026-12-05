// ui-quality.admin-field-errors (FR-ADM-01): the admin UI shows a field
// error of the Admin API at its field with the server's text. The rule used
// is one that only the Admin API checks: the slugs "portal" and "tunnel" are
// reserved, because portal.<base-domain> and tunnel.<base-domain> are the
// portal's and the tunnel endpoint's host names (section 5.14), and the
// form's own pattern accepts them. The
// application is refused, so nothing is created.
import { expect, feature } from '../../framework';
import { firstHttpApp, application } from '../http-publishing/apps';

feature('ui-quality.admin-field-errors', async ({ admin, apps, name, step, cleanup }) => {
  const a = await admin('system-admin');
  const template = await application(a.api, firstHttpApp(apps('http', 'https')).name);
  const appName = name('reserved-slug');
  cleanup('delete the application if it was created', async () => {
    for (const x of (await a.api.list<{ id: string; name: string }>('/applications')).filter((x) => x.name === appName)) {
      await a.api.remove(`/applications/${x.id}`);
    }
  });
  // The detail text as the Admin API words it.
  const probe = await a.api.raw('POST', '/applications', {
    body: { name: appName, slug: 'portal', protocol: 'http', ray_group_id: template.ray_group_id, target: template.target },
  });
  expect(probe.status(), 'Admin API answer to the reserved slug').toBe(422);
  const problem = (await probe.json()) as { errors?: { pointer: string; detail: string }[] };
  const detail = problem.errors?.find((e) => e.pointer === '/slug')?.detail ?? '';
  expect(detail, 'field error of /slug').not.toBe('');

  await step(1, async () => {
    await a.ui.goto('/applications');
    await a.page.getByTestId('create').click();
    await expect(a.page.getByTestId('create-applications')).toBeVisible();
    const values: Record<string, string> = {
      name: appName,
      slug: 'portal',
      protocol: 'http',
      'target.host': template.target.host,
      'target.port': String(template.target.port),
      ray_group_id: template.ray_group_id,
    };
    for (const [path, value] of Object.entries(values)) await a.ui.fill(path, value);
    await a.page.getByTestId('save').click();
  });

  await step('expect', async () => {
    await expect(a.ui.field('slug')).toHaveAccessibleDescription(new RegExp(detail.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), { timeout: 15_000 });
    await expect(a.page.getByTestId('create-applications')).toBeVisible();
    expect((await a.api.list<{ name: string }>('/applications')).some((x) => x.name === appName), 'an application was created').toBe(false);
  });
});
