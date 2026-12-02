import { readFileSync } from 'node:fs';
import { connect, rootCertificates, type PeerCertificate } from 'node:tls';
import { expect, feature } from '../../framework';

function probe(host: string, ca: string[]): Promise<{ host: string; error?: string; validTo?: Date }> {
  return new Promise((resolve) => {
    const socket = connect({ host, port: 443, servername: host, ca, timeout: 15_000 }, () => {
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

feature('certificates.public-chain', async ({ admin, profile, step }) => {
  const a = await admin('auditor');
  const apps = await a.api.list<{ name: string; hostname: string }>('/applications');
  const hosts = [profile.portal_url, profile.admin_url, profile.idp_issuer].map((u) => new URL(u).hostname);
  for (const app of profile.existing_apps) {
    const found = apps.find((x) => x.name === app.name);
    if (found && (app.protocol === 'http' || app.protocol === 'https')) hosts.push(found.hostname);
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
