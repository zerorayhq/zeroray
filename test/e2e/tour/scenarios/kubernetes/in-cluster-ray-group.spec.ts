// kubernetes.in-cluster-ray-group (FR-ADM-08, FR-CON-01, ADR-0085 decision
// 3.4): a ray group whose RayGroup custom resource has spec.rays shows rays
// that run as the pods of the operator's StatefulSet <RayGroup>-ray, online,
// and the admin UI shows the ray group as managed by the operator. The ray
// group is found through the marker, not by name, so the feature reads any
// installation with such a RayGroup.
//
// CA pinning (ADR-0094, NFR-SEC-03, issue #430): the operator gives each pod
// the CA fingerprints of its token. For every online ray whose used token is
// still listed (used tokens stay listed for a week after expiry), the token
// carries ca_fingerprints, the pod reads its token from the pinned key and
// the fingerprints file (kit hook k8s-ray-pin), and that file holds exactly
// the token's fingerprints. A ray that supports pinning enrolls only against
// those roots, so an online ray proves a pinned enrollment.
import { expect, feature } from '../../framework';
import { kitHook } from '../../framework/kit';
import { operatorTool, reference, type Marker } from './k8s';

type Group = { id: string; name: string; managed_by?: Marker | null };
type Ray = { id: string; name: string; hostname?: string; state: string; ray_group_id: string; revoked_at?: string | null };
type Token = { id: string; kind: string; state: string; used_by?: string | null; ca_fingerprints?: string[] };
type Pin = { ray: string; fingerprints: string[]; tokenFile: string; fingerprintsFile: string; podFingerprints: string };

/** Parses the "key value" lines of the kit hook k8s-ray-pin. */
function podPin(out: string): { tokenFile: string; fingerprintsFile: string; podFingerprints: string } {
  const v = new Map(out.split('\n').map((l) => [l.split(' ')[0] ?? '', l.slice(l.indexOf(' ') + 1).trim()] as const));
  return { tokenFile: v.get('token_file') ?? '', fingerprintsFile: v.get('fingerprints_file') ?? '', podFingerprints: v.get('fingerprints') ?? '' };
}

feature('kubernetes.in-cluster-ray-group', async ({ admin, profile, step }) => {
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
  const pins = await step(3, async () => {
    const tokens = await sys.api.list<Token>('/enrollment-tokens', { ray_group_id: found.group.id, kind: 'ray' });
    const out: Pin[] = [];
    for (const r of found.rays.filter((x) => x.state === 'online')) {
      const tok = tokens.find((t) => t.used_by === r.id && t.state === 'used');
      if (!tok) continue;
      const pod = podPin(await kitHook(profile, ['k8s-ray-pin', found.ref.namespace, r.hostname ?? '']));
      out.push({ ray: r.id, fingerprints: tok.ca_fingerprints ?? [], ...pod });
    }
    return out;
  });
  await step('expect', async () => {
    expect(found.notice).toContain(operatorTool);
    expect(found.notice).toContain(found.group.managed_by!.id!);
    expect(found.rays.filter((r) => r.state === 'online').length, 'online in-cluster rays').toBeGreaterThan(0);
    for (const r of found.rays) expect(r.hostname ?? '', `host name of ray ${r.id}`).toMatch(found.pod);
    expect(listed, 'the rays list shows an online in-cluster ray').not.toBe('');
    expect(pins.length, 'online in-cluster rays whose used enrollment token is still listed').toBeGreaterThan(0);
    for (const p of pins) {
      expect(p.fingerprints.length, `ca_fingerprints of the token of ray ${p.ray}`).toBeGreaterThan(0);
      for (const f of p.fingerprints) expect(f, `CA fingerprint of ray ${p.ray}`).toMatch(/^[0-9a-f]{64}$/);
      expect(p.fingerprintsFile, `pod of ray ${p.ray} reads the CA fingerprints file`).toBe('/etc/zeroray/enrollment/$(POD_NAME).ca-fingerprints');
      expect(p.tokenFile, `pod of ray ${p.ray} reads its token from the pinned key`).toBe('/etc/zeroray/enrollment/$(POD_NAME).token');
      expect(p.podFingerprints, `CA fingerprints given to the pod of ray ${p.ray}`).toBe(p.fingerprints.join(','));
    }
  });
});
