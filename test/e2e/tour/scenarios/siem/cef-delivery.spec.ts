import { expect, feature } from '../../framework';
import { KitServices } from '../../framework/kit';
import { application, firstHttpApp } from '../http-publishing/apps';
import { accessEvent, cefExtension, field, openApp, received, refuseApp, sinkDestination } from './sink';

feature('siem.cef-delivery', async ({ admin, user, apps, profile, name, step, since, cleanup }) => {
  const kit = await KitServices.open(profile.siem_sink);
  cleanup('close the kit client', () => kit.dispose());
  const sys = await admin('system-admin');
  const app = await application(sys.api, firstHttpApp(apps('http', 'https')).name);
  const id = await step(1, () => sinkDestination(sys, kit, name('cef'), 'cef'));
  cleanup('delete SIEM destination', () => sys.api.remove(`/siem-destinations/${id}`));
  // A fresh session: the data plane reuses a grant it already holds for a
  // session and application, so a shared session that opened this
  // application in an earlier feature would cause no new decision and no
  // access event after the destination was created.
  const allowed = await user('user-allowed', { fresh: true });
  const denied = await user('user-denied');
  await step(2, async () => {
    await openApp(allowed, app.hostname);
    await refuseApp(denied, app.hostname);
  });
  await step('expect', async () => {
    const events = [await accessEvent(sys, since, app.id, allowed), await accessEvent(sys, since, app.id, denied)];
    expect(events[0]!.outcome, 'the two access events differ in outcome').not.toBe(events[1]!.outcome);
    for (const ev of events) {
      const line = await received(kit, sys, id, 'CEF:0|ZeroRay|ZeroRay|', `externalId=${ev.id}`);
      const ext = cefExtension(line);
      expect(ext, `CEF line of audit event ${ev.id}`).toMatchObject({
        externalId: ev.id,
        cat: 'access',
        act: field(ev, 'action'),
        outcome: ev.outcome,
        dhost: field(ev, 'target.name'),
        cs6: app.id,
      });
      if (field(ev, 'actor.name')) expect(ext.suser).toBe(field(ev, 'actor.name'));
    }
    const dest = await sys.api.get<{ delivery?: { last_error?: string | null } }>(`/siem-destinations/${id}`);
    expect(dest.delivery?.last_error ?? null, 'delivery error of the destination').toBeNull();
  });
});
