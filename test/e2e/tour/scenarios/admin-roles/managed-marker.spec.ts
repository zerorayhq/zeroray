import { expect, feature, type AdminActor } from '../../framework';
import type { Item } from '../../framework/api';
import { doc, testIdp } from '../policies/policy';

// The admin UI part of the ownership marker managed_by (ADR-0085 decision 8,
// FR-ADM-03, issue #312): lists and detail pages show "Managed by <tool>"
// with the tool's reference, a change and a delete wait for a warning, and
// the Auditor sees the marker on read-only pages. The tour sets the marker
// through the Admin API as a tool would; admin-roles.managed-by-marker covers
// the API itself.

type Marker = { tool: string; id?: string };
type Marked = Item & { name: string; managed_by?: Marker | null };

interface Target {
  /** Admin UI resource key (route and data-testid suffix). */
  resource: 'ray-groups' | 'applications' | 'policies';
  id: string;
  name: string;
  owner: AdminActor;
  /** List page that shows the object on its first page. */
  list: string;
  /** data-testid that a confirmed save shows. */
  done: string;
}

feature('admin-roles.managed-marker', async ({ admin, profile, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const marker: Marker = { tool: name('tool'), id: name('ref') };

  const targets = await step(1, async () => {
    const group = await sys.api.create<Marked>('/ray-groups', { name: name('mm-group'), managed_by: marker });
    cleanup('delete ray group', () => sys.api.remove(`/ray-groups/${group.id}`).catch(() => undefined));
    const app = await sys.api.create<Marked>('/applications', {
      name: name('mm-app'),
      slug: name('mm-app'),
      protocol: 'http',
      ray_group_id: group.id,
      enabled: false,
      target: { host: 'target-web', port: 8080 },
      http: { identity_headers: false },
      managed_by: marker,
    });
    cleanup('delete application', () => sys.api.remove(`/applications/${app.id}`).catch(() => undefined));
    const policy = await pa.api.create<Marked>('/policies', {
      name: name('mm-policy'),
      kind: 'policy',
      document: doc({ rule: 'user', idp: await testIdp(pa.api, profile), in: [name('nobody')] }),
      managed_by: marker,
    });
    cleanup('delete policy', () => pa.api.remove(`/policies/${policy.id}`).catch(() => undefined));
    const q = (n: string) => `?q=${encodeURIComponent(n)}`;
    const list: Target[] = [
      { resource: 'ray-groups', id: group.id, name: group.name, owner: sys, list: '/ray-groups', done: 'action-result' },
      { resource: 'applications', id: app.id, name: app.name, owner: sys, list: `/applications${q(app.name)}`, done: 'action-result' },
      { resource: 'policies', id: policy.id, name: policy.name, owner: pa, list: `/policies${q(policy.name)}`, done: 'policy-notice' },
    ];
    return list;
  });

  const edits = await step(2, async () => {
    const out: Record<string, { listCell: string; notice: string; warning: string; nameAfterCancel: string; after: Marked }> = {};
    for (const t of targets) {
      const ui = t.owner.ui;
      await ui.goto(t.list);
      const row = ui.page.locator('tr', { has: ui.row(t.name) });
      await expect(row).toBeVisible({ timeout: 30_000 });
      const listCell = await row.getByTestId('managed-by').innerText();
      await ui.goto(`/${t.resource}/${t.id}`);
      const notice = await ui.page.getByTestId('managed-notice').innerText();
      await ui.fill('name', `${t.name}-renamed`);
      const warning = await ui.saveToWarning();
      await ui.cancelWarning();
      const nameAfterCancel = (await t.owner.api.get<Marked>(`/${t.resource}/${t.id}`)).name;
      await ui.saveToWarning();
      await ui.confirmWarning(t.done);
      const after = await t.owner.api.get<Marked>(`/${t.resource}/${t.id}`);
      out[t.resource] = { listCell, notice, warning, nameAfterCancel, after };
    }
    return out;
  });

  const audited = await step(3, async () => {
    const aud = await admin('auditor');
    const out: Record<string, { notice: string; saveButtons: number }> = {};
    for (const t of targets) {
      await aud.ui.goto(`/${t.resource}/${t.id}`);
      const notice = await aud.ui.page.getByTestId('managed-notice').innerText();
      out[t.resource] = { notice, saveButtons: await aud.ui.page.getByTestId('save').count() };
    }
    return out;
  });

  const deleted = await step(4, async () => {
    const out: Record<string, { dialog: string; status: number }> = {};
    // The application goes before its ray group.
    for (const t of [targets[1]!, targets[0]!, targets[2]!]) {
      const ui = t.owner.ui;
      await ui.goto(`/${t.resource}/${t.id}`);
      const dialog = await ui.deleteCurrent(t.resource);
      out[t.resource] = { dialog, status: (await t.owner.api.raw('GET', `/${t.resource}/${t.id}`)).status() };
    }
    return out;
  });

  await step('expect', async () => {
    for (const t of targets) {
      const e = edits[t.resource]!;
      // Lists and detail pages name the tool and its reference, for the Auditor too.
      expect(e.listCell, `${t.resource} list`).toContain(marker.tool);
      expect(e.listCell, `${t.resource} list`).toContain(marker.id!);
      expect(e.notice, `${t.resource} detail`).toContain(marker.tool);
      expect(e.notice, `${t.resource} detail`).toContain(marker.id!);
      expect(audited[t.resource]!.notice, `${t.resource} Auditor detail`).toContain(marker.id!);
      expect(audited[t.resource]!.saveButtons, `${t.resource} Auditor has no save`).toBe(0);
      // The save waits for a warning; nothing is written after a cancel.
      expect(e.warning, `${t.resource} warning`).toContain(marker.tool);
      expect(e.nameAfterCancel, `${t.resource} after cancel`).toBe(t.name);
      // After the confirmation the name changes and the marker stays.
      expect(e.after.name).toBe(`${t.name}-renamed`);
      expect(e.after.managed_by).toEqual(marker);
      // The delete dialog warns, and the object is gone after it.
      const d = deleted[t.resource]!;
      expect(d.dialog, `${t.resource} delete dialog`).toContain(marker.tool);
      expect(d.status, `${t.resource} deleted`).toBe(404);
    }
  });
});
