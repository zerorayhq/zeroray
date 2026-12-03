// Time-limited access requests (FR-POL-09, priority L, ADR-0069): the
// client-side rules of the request form and the mapping of statuses and
// refusal codes to catalog keys. Free of React so node --test can run it.
import type { MessageKey } from "./i18n/i18n.ts";

/** Shortest duration that may be requested (IF-6 min_duration_seconds). */
export const minDurationSeconds = 900;
/** Hard limit of any duration, 30 days (IF-6 AccessRequestCreate). */
export const maxDurationSeconds = 30 * 24 * 3600;
/** IF-6 maxLength of a justification, in characters (code points). */
export const maxJustificationLength = 1000;

/** The preset durations of the form, in hours (ADR-0069 UI flow 2). */
const presetHours = [1, 2, 4, 8] as const;

/** The presets that fit the application's maximum, in seconds. */
export function durationPresets(maxSeconds: number): number[] {
  return presetHours.map((h) => h * 3600).filter((s) => s <= maxSeconds);
}

/** Characters as JSON Schema counts them: Unicode code points. */
export function characterCount(text: string): number {
  return [...text].length;
}

function isControl(cp: number): boolean {
  return cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f);
}

/**
 * Checks a justification against the IF-6 pattern: 1 to 1000 characters, at
 * least one that is not a space, no-break space or control character, and no
 * control character other than line feed. Returns the message key of the
 * first problem, or null when it is valid.
 */
export function justificationProblem(text: string): MessageKey | null {
  let visible = false;
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    if (isControl(cp) && cp !== 0x0a) return "requestAccess.justification.control";
    if (!isControl(cp) && cp !== 0x20 && cp !== 0xa0) visible = true;
  }
  if (!visible) return "requestAccess.justification.required";
  if (characterCount(text) > maxJustificationLength) return "requestAccess.justification.tooLong";
  return null;
}

/**
 * Checks a custom duration in minutes: a whole number from 15 minutes to the
 * application's maximum. Returns the message key of the problem, or null.
 */
export function customDurationProblem(minutes: string, maxSeconds: number): MessageKey | null {
  const trimmed = minutes.trim();
  if (!/^\d+$/.test(trimmed)) return "requestAccess.duration.wholeMinutes";
  const seconds = Number(trimmed) * 60;
  if (seconds < minDurationSeconds || seconds > Math.min(maxSeconds, maxDurationSeconds)) return "requestAccess.duration.outOfRange";
  return null;
}

/** The parts of a duration for display: whole hours and remaining minutes. */
export function durationParts(seconds: number): { hours: number; minutes: number } {
  const total = Math.max(0, Math.floor(seconds / 60));
  return { hours: Math.floor(total / 60), minutes: total % 60 };
}

/** The catalog key and parameters that show a duration. */
export function durationLabel(seconds: number): { key: MessageKey; params: { hours: number; minutes: number } } {
  const parts = durationParts(seconds);
  if (parts.hours === 0) return { key: "duration.minutes", params: parts };
  if (parts.minutes === 0) return { key: "duration.hours", params: parts };
  return { key: "duration.hoursMinutes", params: parts };
}

/** Problem codes of the access request operations and their messages (IF-6). */
const refusals: Readonly<Record<string, MessageKey>> = {
  not_found: "requestAccess.refusal.not_found",
  access_active: "requestAccess.refusal.access_active",
  request_pending: "requestAccess.refusal.request_pending",
  access_allowed: "requestAccess.refusal.access_allowed",
  duration_out_of_range: "requestAccess.refusal.duration_out_of_range",
  validation_failed: "requestAccess.refusal.validation_failed",
  rate_limited: "error.rateLimited",
  network: "error.network",
};

/** The message for a refused request creation; unknown codes get the generic one. */
export function refusalMessage(code: string | undefined): MessageKey {
  return (code && refusals[code]) || "requestAccess.refusal.other";
}

/** The message for a refused cancellation. */
export function cancelRefusalMessage(code: string | undefined, status: number): MessageKey {
  if (code === "request_not_pending") return "requests.cancel.notPending";
  if (status === 404 || code === "not_found") return "requests.cancel.notFound";
  if (code === "rate_limited") return "error.rateLimited";
  if (code === "network") return "error.network";
  return "requests.cancel.failed";
}

export type RequestStatus = "pending" | "approved" | "rejected" | "cancelled" | "expired";
export type GrantStatus = "active" | "expired" | "revoked";

export function statusKey(status: RequestStatus): MessageKey {
  return `requests.status.${status}`;
}

export function grantKey(status: GrantStatus): MessageKey {
  return `requests.grant.${status}`;
}
