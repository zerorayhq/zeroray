// Launch results of remote applications, kept in memory for the session
// shell. They hold a short-lived WebSocket address and are never stored.
import type { RemoteLaunch } from "./api.ts";

export interface RemoteSession {
  applicationId: string;
  name: string;
  remote: RemoteLaunch;
  expiresAt: string;
}

const sessions = new Map<string, RemoteSession>();

export function rememberRemote(session: RemoteSession): void {
  sessions.set(session.applicationId, session);
}

export function remoteSession(applicationId: string): RemoteSession | undefined {
  return sessions.get(applicationId);
}

export function forgetRemote(applicationId: string): void {
  sessions.delete(applicationId);
}
