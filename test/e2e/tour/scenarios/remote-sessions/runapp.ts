// A run-scoped SSH application on the existing SSH application's target and
// ray group, with the secrets file's remote_target account stored and the
// existing application's policy, for the features of threat model F3
// (issue #354). The host key is pinned on the first session (ADR-0050). The
// calling spec turns the trace off, because the request body carries the
// target account.
import type { AdminActor, TourContext } from '../../framework';
import { loadSecrets } from '../../framework/secrets';
import { application, assignPolicy } from '../http-publishing/apps';

export interface RunApp {
  id: string;
  /** The existing application's policy, which allows the user-allowed role. */
  policyId: string;
}

export async function createSshApp(
  ctx: Pick<TourContext, 'apps' | 'name' | 'cleanup'>,
  sys: AdminActor,
  pa: AdminActor,
  suffix: string,
  switches: { clipboard: boolean; file_transfer: boolean },
): Promise<RunApp> {
  const account = loadSecrets().remote_target;
  if (!account) throw new Error('the secrets file has no remote_target');
  const existing = ctx.apps('ssh').find((a) => !a.recording || a.recording === 'off') ?? ctx.apps('ssh')[0];
  if (!existing) throw new Error('the profile names no existing SSH application');
  const template = await application(sys.api, existing.name);
  if (!template.policy_id) throw new Error(`existing application ${template.name} has no policy`);
  const slug = ctx.name(suffix);
  const created = await sys.api.create<{ id: string }>('/applications', {
    name: slug,
    slug,
    protocol: 'ssh',
    ray_group_id: template.ray_group_id,
    enabled: true,
    target: { host: template.target.host, port: template.target.port },
    remote: { ...switches, credentials: { mode: 'stored', username: account.username, password: account.password }, recording: { mode: 'off' } },
  });
  ctx.cleanup('delete application', () => sys.api.remove(`/applications/${created.id}`));
  await assignPolicy(pa, created.id, template.policy_id);
  return { id: created.id, policyId: template.policy_id };
}
