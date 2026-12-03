// Links between audit events, sessions and recordings (FR-REC-04,
// FR-AUD-01, issue #49). Pure, so node --test checks it.
//
// An audit event refers to a recording directly in details.recording_id
// (access.recording_start, access.recording_end) or as its target
// (admin.replay, admin.export, admin.delete, system.recording_delete), and
// indirectly through session_id: a session record can have several
// recordings, so the session link is a filtered list unless the event time
// picks one recording.

export interface AuditEventLike {
  time?: unknown;
  session_id?: unknown;
  target?: unknown;
  details?: unknown;
}

export interface RecordingLike {
  id: string;
  session_id: string;
  started_at: string;
  ended_at?: string | null;
  user?: { id?: string } | null;
  application?: { id?: string } | null;
}

const str = (v: unknown): string => (typeof v === "string" ? v : "");
const obj = (v: unknown): Record<string, unknown> => (typeof v === "object" && v !== null ? (v as Record<string, unknown>) : {});

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** True for a UUID (the Admin API's ResourceId). */
export function isResourceId(v: string): boolean {
  return uuid.test(v);
}

/** The recording an audit event names directly, or null. */
export function recordingIdOf(e: AuditEventLike): string | null {
  const fromDetails = str(obj(e.details).recording_id);
  if (isResourceId(fromDetails)) return fromDetails;
  const target = obj(e.target);
  if (target.type === "recording" && isResourceId(str(target.id))) return str(target.id);
  return null;
}

/** The session record an audit event belongs to, or null. */
export function sessionIdOf(e: AuditEventLike): string | null {
  const s = str(e.session_id);
  return isResourceId(s) ? s : null;
}

/**
 * Whole seconds from the recording's start to the time, when the time falls
 * within the recording (an open recording counts as still running); null
 * otherwise.
 */
export function offsetSeconds(time: string, rec: Pick<RecordingLike, "started_at" | "ended_at">): number | null {
  const at = Date.parse(time);
  const start = Date.parse(rec.started_at);
  if (Number.isNaN(at) || Number.isNaN(start) || at < start) return null;
  const end = rec.ended_at ? Date.parse(rec.ended_at) : NaN;
  if (!Number.isNaN(end) && at > end) return null;
  return Math.floor((at - start) / 1000);
}

/** The recording of a list that was running at the time, or null when none or several were. */
export function recordingAt<R extends Pick<RecordingLike, "started_at" | "ended_at">>(time: string, recs: readonly R[]): R | null {
  const hits = recs.filter((r) => offsetSeconds(time, r) !== null);
  return hits.length === 1 ? (hits[0] ?? null) : null;
}

/** Path of the recording page, opening the player at a time offset in seconds. */
export function recordingHref(id: string, seconds?: number | null): string {
  const base = `/recordings/${encodeURIComponent(id)}`;
  return seconds !== null && seconds !== undefined && seconds > 0 ? `${base}?t=${Math.floor(seconds)}` : base;
}

/** Path of a list page filtered by the given query parameters (empty values are left out). */
export function listHref(path: string, query: Record<string, string | null | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) if (v) q.set(k, v);
  const s = q.toString();
  return s ? `${path}?${s}` : path;
}

/** The ?t= parameter (whole or fractional seconds) in milliseconds, or null when absent or invalid. */
export function parseOffsetParam(v: string | null): number | null {
  if (v === null || v.trim() === "") return null;
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) return null;
  return Math.round(n * 1000);
}

/** Adds a second to an RFC 3339 time (the audit "to" filter is exclusive). */
export function plusOneSecond(time: string): string | null {
  const t = Date.parse(time);
  return Number.isNaN(t) ? null : new Date(t + 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** The audit log filtered to the session's events during the recording. */
export function auditDuringRecordingHref(rec: RecordingLike): string {
  return listHref("/audit-events", {
    session_id: rec.session_id,
    from: rec.started_at,
    to: rec.ended_at ? plusOneSecond(rec.ended_at) : null,
  });
}
