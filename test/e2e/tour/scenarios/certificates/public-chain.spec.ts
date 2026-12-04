import { readFileSync } from 'node:fs';
import { connect, rootCertificates, type PeerCertificate } from 'node:tls';
import { expect, feature } from '../../framework';

function probe(target: string, ca: string[]): Promise<{ host: string; error?: string; validTo?: Date }> {
  const [hostname, port] = target.split(' ') as [string, string];
  const host = port === '443' ? hostname : `${hostname}:${port}`;
  return new Promise((resolve) => {
    const socket = connect({ host: hostname, port: Number(port), servername: hostname, ca, timeout: 15_000 }, () => {
      const cert = socket.getPeerCertificate() as PeerCertificate;
      socket.end();
      resolve({ host, validTo: new Date(cert.valid_to) });
    });
    socket.on('error', (err) => resolve({ host, error: err.message }));
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ host, error: 'timeout' });
    });
  });
}

feature('certificates.public-chain', async ({ admin, profile, step, info }) => {
  const a = await admin('auditor');
  const apps = await a.api.list<{ name: string; hostname: string }>('/applications');
  // Each URL on its own port (the admin UI may listen elsewhere than 443).
  // An identity provider served over plain http presents no chain: it is
  // recorded in the report, not probed (the k3d realm is such a case).
  const hosts: string[] = [];
  for (const u of [profile.portal_url, profile.admin_url, profile.idp_issuer].map((x) => new URL(x))) {
    if (u.protocol !== 'https:') {
      info.annotations.push({ type: 'tour-note', description: `${u.host} is served over ${u.protocol.replace(':', '')}, so it has no certificate chain to check` });
      continue;
    }
    hosts.push(`${u.hostname} ${u.port || '443'}`);
  }
  for (const app of profile.existing_apps) {
    const found = apps.find((x) => x.name === app.name);
    if (found && (app.protocol === 'http' || app.protocol === 'https')) hosts.push(`${found.hostname} 443`);
  }
  const ca = [...rootCertificates, ...(profile.ca_file ? [readFileSync(profile.ca_file, 'utf8')] : [])];
  const results = await step(1, () => Promise.all([...new Set(hosts)].map((h) => probe(h, ca))));
  await step('expect', async () => {
    const soon = Date.now() + 14 * 24 * 3600 * 1000;
    const problems = results.flatMap((r) =>
      r.error ? [`${r.host}: ${r.error}`] : r.validTo && r.validTo.getTime() < soon ? [`${r.host}: expires ${r.validTo.toISOString()}`] : [],
    );
    expect(problems).toEqual([]);
  });
});
