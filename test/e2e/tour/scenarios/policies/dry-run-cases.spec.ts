import { expect, feature } from '../../framework';
import { doc, testIdp, withIdp, type Evaluation } from './policy';

interface Case {
  id: string;
  policy: unknown;
  subject: { subject: string; groups?: string[]; amr?: string[] };
  context?: Record<string, string>;
  decision: 'allow' | 'deny';
  reason: string;
}

feature('policies.dry-run-cases', async ({ admin, profile, step, notRun, case: row }) => {
  const c = row as unknown as Case;
  const pa = await admin('policy-admin');
  const [anchor] = await pa.api.list('/policies', { kind: 'policy', limit: '1' });
  if (!anchor) notRun('the installation has no policy to run a dry-run on');
  const idp = await testIdp(pa.api, profile);
  const result = await step(1, () =>
    pa.api.json<Evaluation>('POST', `/policies/${anchor!.id}:evaluate`, {
      body: { subject: { idp_id: idp, ...c.subject }, context: c.context ?? {}, document: doc(withIdp(c.policy, idp)) },
    }),
  );
  await step('expect', async () => {
    expect({ decision: result.decision, reason: result.reason }).toEqual({ decision: c.decision, reason: c.reason });
    expect(result.trace.length, 'trace entries').toBeGreaterThan(0);
  });
});
