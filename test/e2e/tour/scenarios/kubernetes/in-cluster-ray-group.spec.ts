// kubernetes.in-cluster-ray-group (FR-ADM-08, FR-CON-01, ADR-0085 decision
// 3.4): a ray group whose RayGroup custom resource has spec.rays shows rays
// that run as the pods of the operator's StatefulSet <RayGroup>-ray, online,
// and the admin UI shows the ray group as managed by the operator. The ray
// group is found through the marker, not by name, so the feature reads any
// installation with such a RayGroup.
import { expect, feature } from '../../framework';
import { operatorTool, reference, type Marker } from './k8s';

type Group = { id: string; name: string; managed_by?: Marker | null };
type Ray = { id: string; name: string; hostname?: string; state: string; ray_group_id: string; revoked_at?: string | null };

feature('kubernetes.in-cluster-ray-group', async ({ admin, step }) => {
  const sys = await admin('system-admin');
  const found = await step(1, async () => {
    const groups = await sys.api.list<Group>('/ray-groups', { managed_by_tool: operatorTool });
    for (const g of groups) {
      const ref = reference(g.managed_by?.id);
      if (g.managed_by?.tool !== operatorTool || ref?.kind !== 'RayGroup') continue;
      const rays = (await sys.api.list<Ray>('/rays', { ray_group_id: g.id })).filter((r) => !r.revoked_at);
      const pod = new RegExp(`^${ref.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}-ray-\\d+$`);
      if (rays.length > 0 && rays.every((r) => pod.test(r.hostname ?? ''))) {
        await sys.ui.goto(`/ray-groups/${g.id}`);
        const notice = await sys.page.getByTestId('managed-notice').innerText();
        return { group: g, ref, rays, pod, notice };
      }
    }
    throw new Error(`no ray group managed by ${operatorTool} has rays named after the pods of a RayGroup (${groups.length} managed ray groups)`);
  });
  const listed = await step(2, async () => {
    await sys.ui.goto('/rays');
    const online = found.rays.find((r) => r.state === 'online');
    if (!online) return '';
    const row = await sys.ui.findRow(online.name);
    return row.innerText();
  });
  await step('expect', async () => {
    expect(found.notice).toContain(operatorTool);
    expect(found.notice).toContain(found.group.managed_by!.id!);
    expect(found.rays.filter((r) => r.state === 'online').length, 'online in-cluster rays').toBeGreaterThan(0);
    for (const r of found.rays) expect(r.hostname ?? '', `host name of ray ${r.id}`).toMatch(found.pod);
    expect(listed, 'the rays list shows an online in-cluster ray').not.toBe('');
  });
});
