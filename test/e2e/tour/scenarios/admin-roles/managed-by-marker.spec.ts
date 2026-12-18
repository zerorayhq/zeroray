import { expect, feature } from '../../framework';
import type { Item } from '../../framework/api';
import { doc, testIdp } from '../policies/policy';

// The ownership marker managed_by of ADR-0085 (FR-ADM-03, issue #312): the
// Admin API stores and returns it, finds marked resources with the exact
// filters managed_by_tool and managed_by_id, replaces it as a whole, clears
// it with null, audits each change with before and after values, and does
// not restrict changes to a managed resource.

type Marked = Item & { managed_by?: { tool: string; id?: string } | null };

feature('admin-roles.managed-by-marker', async ({ admin, profile, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const tool = 'zeroray-tour';
  const marker = { tool, id: name('owner') };
  const since = new Date(Date.now() - 5_000);

  const { group, policy } = await step(1, async () => {
    const g = await sys.api.create<Marked>('/ray-groups', { name: name('managed-group'), managed_by: marker });
    cleanup('delete ray group', () => sys.api.remove(`/ray-groups/${g.id}`));
    const p = await pa.api.create<Marked & { version: number }>('/policies', {
      name: name('managed-policy'),
      kind: 'policy',
      document: doc({ rule: 'user', idp: await testIdp(pa.api, profile), in: [name('nobody')] }),
      managed_by: marker,
    });
    cleanup('delete policy', () => pa.api.remove(`/policies/${p.id}`));
    return { group: g, policy: p };
  });

  const found = await step(2, async () => ({
    groups: await sys.api.list<Marked>('/ray-groups', { managed_by_tool: tool, managed_by_id: marker.id }),
    groupsById: await sys.api.list<Marked>('/ray-groups', { managed_by_id: marker.id }),
    policies: await pa.api.list<Marked>('/policies', { managed_by_tool: tool, managed_by_id: marker.id }),
    none: await sys.api.list<Marked>('/ray-groups', { managed_by_tool: tool, managed_by_id: `${marker.id}-other` }),
  }));

  const replaced = await step(3, async () => ({
    group: await sys.api.patch<Marked>(`/ray-groups/${group.id}`, { managed_by: { tool: 'other-tool' } }),
    policy: await pa.api.patch<Marked & { version: number }>(`/policies/${policy.id}`, { managed_by: { tool: 'other-tool' } }),
  }));

  const cleared = await step(4, async () => ({
    group: await sys.api.patch<Marked>(`/ray-groups/${group.id}`, { managed_by: null, description: name('edited') }),
    policy: await pa.api.patch<Marked & { version: number }>(`/policies/${policy.id}`, { managed_by: null }),
  }));

  await step('expect', async () => {
    expect(group.managed_by).toEqual(marker);
    expect(policy.managed_by).toEqual(marker);
    expect(found.groups.map((g) => g.id)).toEqual([group.id]);
    expect(found.groupsById.map((g) => g.id)).toEqual([group.id]);
    expect(found.policies.map((p) => p.id)).toEqual([policy.id]);
    expect(found.none).toEqual([]);
    // Replaced as a whole: the id of the old marker is gone.
    expect(replaced.group.managed_by).toEqual({ tool: 'other-tool' });
    expect(replaced.policy.managed_by).toEqual({ tool: 'other-tool' });
    // A marker change alone creates no new policy version.
    expect(replaced.policy.version).toBe(policy.version);
    expect(cleared.group.managed_by ?? null).toBeNull();
    expect(cleared.policy.managed_by ?? null).toBeNull();
    expect(cleared.policy.version).toBe(policy.version);
    // Each change is audited with the marker before and after.
    await expect
      .poll(
        async () => {
          const events = await sys.api.auditSince(since, { target_id: group.id });
          return events
            .filter((e) => e.action === 'update')
            .map((e) => {
              const d = e.details as { before?: Marked; after?: Marked } | undefined;
              return [d?.before?.managed_by?.tool ?? null, d?.after?.managed_by?.tool ?? null];
            })
            .sort();
        },
        { timeout: 30_000 },
      )
      .toEqual([
        ['other-tool', null],
        [tool, 'other-tool'],
      ]);
  });
});
