// Helpers of the recording features.
import type { ExistingApp } from '../../framework';
import type { UserActor } from '../../framework';
import { closeSession, openRemote } from '../remote-sessions/remote';

export function recordedApp(apps: ExistingApp[]): ExistingApp {
  const app = apps.find((a) => a.recording === 'on' || a.recording === 'required');
  if (!app) throw new Error('the profile names no existing remote application with recording on or required');
  return app;
}

/** Opens the recorded application until it draws and closes the session; returns the application ID. */
export async function recordShortSession(u: UserActor, portalURL: string, app: ExistingApp): Promise<string> {
  const listed = (await u.api.applications()).find((a) => a.name === app.name);
  if (!listed) throw new Error(`${app.name} is not in the allowed user's launcher`);
  const launched = await openRemote(u.page, portalURL, listed.id);
  if (launched.error) throw new Error(`recorded session did not draw: ${launched.error}`);
  await u.page.waitForTimeout(3_000);
  await closeSession(u.page);
  return listed.id;
}
