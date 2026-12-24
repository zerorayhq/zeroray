// siem.checkpoint-anchoring (FR-AUD-03, FR-AUD-04, issue #279, ADR-0081):
// the signed audit checkpoints reach a SIEM over TLS, the audit_anchor issue
// tells when they do not, and controlplane audit verify-anchors compares the
// SIEM's copy with the stored chain (docs/operations/siem.md, "Anchor the
// audit checkpoints outside the deployment").
//
// The control plane writes a checkpoint every audit.checkpoint_interval (one
// hour by default; Helm value controlplane.audit.checkpointInterval) and a
// new destination starts at the chain head, so the feature waits for the
// first checkpoint after it created its destination. The k3d install sets
// the interval to 2 minutes when it installs the tour kit
// (deploy/ci/k3d-install.sh); an installation with a longer interval makes
// the wait below time out with a message that says so. The comparison runs
// in the control plane container through the kit hook (audit-verify-anchors).
import { expect, feature } from '../../framework';
import type { AuditEvent } from '../../framework/api';
import { KitServices, kitHook, type SyslogMessage } from '../../framework/kit';
import { sinkDestination } from './sink';

/** audit.checkpoint_interval of the installation (controlplane.audit.checkpointInterval=2m in k3d-install.sh). */
const checkpointIntervalMs = 2 * 60_000;
/**
 * How long the feature waits for the next checkpoint after creating its
 * destination: two intervals (the tick after the destination's own audit
 * entry, one more if a replica's tick just missed it) plus delivery margin.
 */
const checkpointWaitMs = 2 * checkpointIntervalMs + 2 * 60_000;

type Issue = { id: string; category?: string; title: string };
type Destination = { id: string; name: string; enabled: boolean; transport: string };
type AnchorReport = {
  valid: boolean;
  checked: number;
  anchored: number;
  mismatches?: { checkpoint_id?: string; reason?: string; [k: string]: unknown }[];
  chain: { valid: boolean };
};

const checkpointFilter = ['class="system"', 'action="checkpoint"'];

/** Runs the comparison in the control plane container on lines; returns its exit status and report. */
async function verifyAnchors(profile: Parameters<typeof kitHook>[0], lines: string[]): Promise<{ status: number; report: AnchorReport }> {
  const out = await kitHook(profile, ['audit-verify-anchors'], { input: lines.join('\n') + '\n', timeoutMs: 120_000 });
  const m = /^status (\d+)\n([\s\S]*)$/.exec(out.trim());
  if (!m) throw new Error(`unexpected output of audit-verify-anchors: ${out.slice(0, 300)}`);
  return { status: Number(m[1]), report: JSON.parse(m[2]!) as AnchorReport };
}

/** Changes the first character of the hash="..." value of a key-value line. */
function alterHash(line: string): string {
  const m = /( hash=")([0-9a-f])/.exec(line);
  if (!m) throw new Error(`no hash in checkpoint line: ${line.slice(0, 200)}`);
  const swapped = m[2] === '0' ? '1' : '0';
  return line.slice(0, m.index) + m[1] + swapped + line.slice(m.index + m[0].length);
}

feature('siem.checkpoint-anchoring', async ({ admin, profile, name, step, cleanup, info }) => {
  info.setTimeout(checkpointWaitMs + 10 * 60_000);
  const kit = await KitServices.open(profile.siem_sink);
  cleanup('close the kit client', () => kit.dispose());
  const sys = await admin('system-admin');
  const anchorIssues = async () => (await sys.api.list<Issue>('/issues', { state: 'open' })).filter((i) => i.category === 'audit_anchor');
  const newestCheckpoint = async (): Promise<AuditEvent | undefined> =>
    (await sys.api.get<{ items: AuditEvent[] }>('/audit-events', { class: 'system', action: 'checkpoint', limit: '1' })).items[0];

  await step(1, async () => {
    const tls = (await sys.api.list<Destination>('/siem-destinations')).filter((d) => d.enabled && d.transport === 'tcp_tls');
    expect(tls.map((d) => d.name), 'no enabled TLS destination before the feature (given)').toEqual([]);
    if (!(await newestCheckpoint())) {
      throw new Error('the installation has no signed audit checkpoint yet: it writes one per checkpoint interval (given: signed checkpoints exist)');
    }
    await expect
      .poll(async () => (await anchorIssues()).length, { timeout: 120_000, intervals: [5_000], message: 'audit_anchor is open without a TLS destination' })
      .toBeGreaterThan(0);
    const issue = (await anchorIssues())[0]!;
    await sys.ui.goto('/issues');
    await expect(sys.ui.row(issue.title).first()).toBeVisible();
  });

  // Checkpoint lines the sink received after the destination was created.
  let created = new Date();
  let lines: SyslogMessage[] = [];
  const fresh = async () => (await kit.messages(...checkpointFilter)).filter((m) => Date.parse(m.received_at) >= created.getTime());
  await step(2, async () => {
    created = new Date();
    const id = await sinkDestination(sys, kit, name('anchor'), 'kv');
    cleanup('delete SIEM destination', () => sys.api.remove(`/siem-destinations/${id}`));
    console.log(`tour: waiting up to ${checkpointWaitMs / 60_000} min for the next audit checkpoint`);
    try {
      await expect.poll(async () => (lines = await fresh()).length, { timeout: checkpointWaitMs, intervals: [10_000] }).toBeGreaterThan(0);
    } catch (err) {
      const cp = await newestCheckpoint().catch(() => undefined);
      const dest = await sys.api.get<{ delivery?: unknown }>(`/siem-destinations/${id}`).catch((e: unknown) => ({ delivery: String(e) }));
      throw new Error(
        `no checkpoint reached the sink within ${checkpointWaitMs / 60_000} min of creating the destination; newest stored checkpoint ${cp?.time ?? 'none'}; ` +
          `destination delivery ${JSON.stringify(dest.delivery ?? null)}. The installation must write checkpoints every ` +
          `${checkpointIntervalMs / 60_000} min (audit.checkpoint_interval, Helm value controlplane.audit.checkpointInterval).`,
        { cause: err },
      );
    }
  });

  let valid: { status: number; report: AnchorReport } | undefined;
  let altered: { status: number; report: AnchorReport } | undefined;
  await step(3, async () => {
    const copy = lines.map((m) => m.message);
    valid = await verifyAnchors(profile, copy);
    altered = await verifyAnchors(profile, [alterHash(copy[copy.length - 1]!)]);
  });

  await step('expect', async () => {
    // The newest checkpoint is in the sink: the issue resolves at the
    // detector's next run.
    await expect
      .poll(async () => (await anchorIssues()).map((i) => i.title), { timeout: 120_000, intervals: [5_000], message: 'audit_anchor resolves' })
      .toEqual([]);
    expect(valid!.report.valid, `report of the sink's copy: ${JSON.stringify(valid!.report).slice(0, 500)}`).toBe(true);
    expect(valid!.status, 'exit status of the comparison of the sink copy').toBe(0);
    expect(valid!.report.anchored, 'anchored checkpoints').toBeGreaterThan(0);
    expect(valid!.report.chain.valid, 'stored chain verifies').toBe(true);
    expect(altered!.report.valid, `report of the altered copy: ${JSON.stringify(altered!.report).slice(0, 500)}`).toBe(false);
    expect(altered!.status, 'exit status of the comparison of the altered copy').toBe(1);
    expect(altered!.report.mismatches?.length ?? 0, 'the altered checkpoint is named').toBeGreaterThan(0);
  });
});
