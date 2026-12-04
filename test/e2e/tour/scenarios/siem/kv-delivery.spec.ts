import { expect, feature } from '../../framework';
import { KitServices } from '../../framework/kit';
import { application, firstHttpApp } from '../http-publishing/apps';
import { accessEvent, field, kvPairs, openApp, received, sinkDestination } from './sink';

feature('siem.kv-delivery', async ({ admin, user, apps, profile, name, step, since, cleanup }) => {
  const kit = await KitServices.open(profile.siem_sink);
  cleanup('close the kit client', () => kit.dispose());
  const sys = await admin('system-admin');
  const app = await application(sys.api, firstHttpApp(apps('http', 'https')).name);
  const id = await step(1, () => sinkDestination(sys, kit, name('kv'), 'kv'));
  cleanup('delete SIEM destination', () => sys.api.remove(`/siem-destinations/${id}`));
  // A fresh session: the data plane reuses a grant it already holds for a
  // session and application, so a shared session that opened this
  // application in an earlier feature would cause no new decision and no
  // access event after the destination was created.
  const allowed = await user('user-allowed', { fresh: true });
  await step(2, () => openApp(allowed, app.hostname));
  await step('expect', async () => {
    const ev = await accessEvent(sys, since, app.id, allowed);
    const line = await received(kit, sys, id, `id="${ev.id}"`, 'class="access"');
    const kv = kvPairs(line);
    expect(kv, `key-value line of audit event ${ev.id}`).toMatchObject({
      id: ev.id,
      class: 'access',
      action: field(ev, 'action'),
      outcome: ev.outcome,
      'target.id': app.id,
      'target.name': field(ev, 'target.name'),
    });
    expect(Date.parse(kv.time ?? ''), 'time parses').toBe(Date.parse(ev.time));
    expect(() => JSON.parse(kv.details ?? ''), 'details is JSON').not.toThrow();
    expect(kv.hash, 'the chain hash is in the line').toBeTruthy();
  });
});
