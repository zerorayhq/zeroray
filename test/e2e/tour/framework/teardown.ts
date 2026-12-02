// Global teardown: forget the run's sign-ins.
import { dropSessions } from './sessions';

export default async function globalTeardown(): Promise<void> {
  const raw = process.env.UXT_RUN_INFO;
  if (raw) dropSessions((JSON.parse(raw) as { id: string }).id);
}
