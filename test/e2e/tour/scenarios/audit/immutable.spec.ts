import { expect, feature } from '../../framework';
import type { AuditEvent } from '../../framework/api';

feature('audit.immutable', async ({ admin, step }) => {
  const a = await admin('system-admin');
  const [event] = await a.api.list<AuditEvent>('/audit-events', { limit: '1' });
  if (!event) throw new Error('the audit log is empty');
  const before = await a.api.get<AuditEvent & { hash: string }>(`/audit-events/${event.id}`);
  const results = await step(1, async () => {
    const patch = await a.api.raw('PATCH', `/audit-events/${event.id}`, { body: { outcome: 'changed' }, headers: { 'Content-Type': 'application/merge-patch+json', 'If-Match': '*' } });
    const put = await a.api.raw('PUT', `/audit-events/${event.id}`, { body: before, headers: { 'If-Match': '*' } });
    const del = await a.api.raw('DELETE', `/audit-events/${event.id}`, { headers: { 'If-Match': '*' } });
    return { patch: patch.status(), put: put.status(), del: del.status() };
  });
  await step('expect', async () => {
    for (const [method, status] of Object.entries(results)) expect([404, 405], `${method} answered ${status}`).toContain(status);
    const after = await a.api.get<AuditEvent & { hash: string }>(`/audit-events/${event.id}`);
    expect(after.hash).toBe(before.hash);
    expect(after.outcome).toBe(before.outcome);
  });
});
