import { expect, feature } from '../../framework';

type Certificate = {
  id: string;
  name: string;
  source: string;
  status: string;
  hostnames: string[];
  not_after?: string | null;
  last_renewed_at?: string | null;
  last_error?: string | null;
  certificate_pem?: string | null;
};

// The private ACME CA validates the run-scoped host name with TLS-ALPN-01
// against the data plane replicas (ADR-0053); an order takes a few seconds,
// a retried validation longer.
const orderTimeout = 180_000;

feature('certificates.acme-issue', async ({ admin, profile, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const certName = name('acme');
  const host = `${certName}.${profile.acme_domain}`;
  const since = new Date();
  const settled = async (id: string, done: (c: Certificate) => boolean): Promise<Certificate> => {
    let last: Certificate | undefined;
    await expect
      .poll(
        async () => {
          last = await sys.api.get<Certificate>(`/certificates/${id}`);
          if (last.status === 'failed') throw new Error(`ACME order for ${host} failed: ${last.last_error ?? 'no error recorded'}`);
          return done(last);
        },
        { timeout: orderTimeout, intervals: [2_000] },
      )
      .toBe(true);
    return last!;
  };

  const issued = await step(1, async () => {
    const created = await sys.api.create<Certificate>('/certificates', {
      name: certName,
      source: 'acme',
      hostnames: [host],
      acme: { directory_url: profile.acme_directory, challenge: 'tls-alpn-01' },
    });
    cleanup('delete certificate', () => sys.api.remove(`/certificates/${created.id}`));
    return settled(created.id, (c) => c.status === 'valid' && Boolean(c.not_after));
  });

  const renewed = await step(2, async () => {
    const renamed = name('acme-renamed');
    expect((await sys.api.patch<Certificate>(`/certificates/${issued.id}`, { name: renamed })).name).toBe(renamed);
    // Expiry has one-second resolution: start the renewal in a later second.
    await new Promise((r) => setTimeout(r, 1_500));
    await sys.api.json('POST', `/certificates/${issued.id}:renew`);
    const out = await settled(issued.id, (c) => c.status === 'valid' && c.last_renewed_at !== issued.last_renewed_at);
    await sys.api.remove(`/certificates/${issued.id}`);
    return out;
  });

  await step('expect', async () => {
    expect(issued.hostnames).toEqual([host]);
    expect(issued.certificate_pem ?? '').toContain('BEGIN CERTIFICATE');
    expect(Date.parse(renewed.not_after!), 'expiry after renewal').toBeGreaterThan(Date.parse(issued.not_after!));
    const res = await sys.api.raw('GET', `/certificates/${issued.id}`);
    expect(res.status(), 'certificate after delete').toBe(404);
    await expect
      .poll(
        async () => {
          const actions = (await sys.api.auditSince(since, { target_id: issued.id })).map((e) => e.action);
          return ['certificate_issue', 'certificate_renew'].filter((a) => !actions.includes(a));
        },
        { timeout: 60_000, message: 'issue and renewal audit events' },
      )
      .toEqual([]);
  });
});
