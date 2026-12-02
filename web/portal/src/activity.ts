// Applications opened in the current portal session, for the session panel
// (section 10 WS8: "the session panel shows the current session and the
// applications in use"). IF-6 has no list of a session's applications, so
// the portal keeps its own record in sessionStorage: application ID, name,
// kind and time only, bound to the portal session ID, never a URL, ticket
// or WebSocket address. Remote sessions that are open in this tab are
// marked live by the remote session shell.
import { useSyncExternalStore } from "react";

export type ActivityKind = "http" | "rdp" | "vnc" | "ssh" | "telnet";

export interface Activity {
  applicationId: string;
  name: string;
  kind: ActivityKind;
  /** ISO time of the last launch. */
  openedAt: string;
}

const storageKey = "zeroray.activity";
const limit = 20;
const kinds: readonly string[] = ["http", "rdp", "vnc", "ssh", "telnet"];

interface Stored {
  session: string;
  items: Activity[];
}

/** Minimal storage surface (window.sessionStorage), injectable for tests. */
export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

let storage: StorageLike | null = null;
const live = new Set<string>();
const listeners = new Set<() => void>();
let version = 0;

function store(): StorageLike | null {
  if (storage) return storage;
  try {
    return typeof window !== "undefined" ? window.sessionStorage : null;
  } catch {
    return null;
  }
}

/** For tests: replaces the storage. */
export function setActivityStorage(s: StorageLike | null): void {
  storage = s;
  live.clear();
  changed();
}

function changed(): void {
  version++;
  for (const l of listeners) l();
}

function isActivity(v: unknown): v is Activity {
  if (typeof v !== "object" || v === null) return false;
  const a = v as Record<string, unknown>;
  return (
    typeof a.applicationId === "string" &&
    typeof a.name === "string" &&
    typeof a.kind === "string" &&
    kinds.includes(a.kind) &&
    typeof a.openedAt === "string"
  );
}

function read(session: string): Activity[] {
  try {
    const raw = store()?.getItem(storageKey);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as Partial<Stored>;
    if (parsed.session !== session || !Array.isArray(parsed.items)) return [];
    return parsed.items.filter(isActivity).slice(0, limit);
  } catch {
    return [];
  }
}

/** Records a launch of an application in the given portal session, newest first. */
export function recordLaunch(session: string, item: Omit<Activity, "openedAt">, now: Date = new Date()): void {
  const items = read(session).filter((a) => a.applicationId !== item.applicationId);
  items.unshift({ ...item, openedAt: now.toISOString() });
  try {
    store()?.setItem(storageKey, JSON.stringify({ session, items: items.slice(0, limit) } satisfies Stored));
  } catch {
    // Storage full or blocked: the panel just shows less.
  }
  changed();
}

/** Applications launched in this portal session, newest first. */
export function activities(session: string): Activity[] {
  return read(session);
}

/** Marks a remote session as open (true) or closed (false) in this tab. */
export function setLive(applicationId: string, open: boolean): void {
  if (open) live.add(applicationId);
  else live.delete(applicationId);
  changed();
}

export function isLive(applicationId: string): boolean {
  return live.has(applicationId);
}

/** Forgets everything, on logout. */
export function clearActivity(): void {
  live.clear();
  try {
    store()?.removeItem(storageKey);
  } catch {
    // Nothing to clear.
  }
  changed();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Re-renders the caller when the record changes. */
export function useActivityVersion(): number {
  return useSyncExternalStore(subscribe, () => version);
}
