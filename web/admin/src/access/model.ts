// Pure logic of the access request and temporary grant pages (FR-ADM-05,
// FR-POL-08 to FR-POL-10, priority L, ADR-0069): durations, the order of
// the pending queue and of the grant list, the approval duration check and
// the problem codes the decision actions answer with.

/** Shortest duration an approver may grant (ADR-0069 decision 2). */
export const minDurationSeconds = 15 * 60;
/** Longest duration of any request (720 hours). */
export const maxDurationSeconds = 720 * 3600;

export interface DurationParts {
  hours: number;
  minutes: number;
}

/** Whole hours and the remaining whole minutes of a duration in seconds. */
export function durationParts(seconds: number): DurationParts {
  const total = Math.max(0, Math.floor(seconds / 60));
  return { hours: Math.floor(total / 60), minutes: total % 60 };
}

/** Seconds of a duration entered as hours and minutes; null when either is not a whole number. */
export function durationSeconds(hours: number | null, minutes: number | null): number | null {
  const h = hours ?? 0;
  const m = minutes ?? 0;
  if (!Number.isInteger(h) || !Number.isInteger(m) || h < 0 || m < 0) return null;
  return (h * 60 + m) * 60;
}

export type DurationProblem = "invalid" | "tooShort" | "tooLong";

/**
 * Checks an approved duration against the request: whole minutes, at least
 * 15 minutes and at most the requested duration (the API answers 422
 * duration_out_of_range otherwise).
 */
export function approvalDurationProblem(seconds: number | null, requestedSeconds: number): DurationProblem | null {
  if (seconds === null || !Number.isInteger(seconds) || seconds % 60 !== 0) return "invalid";
  if (seconds < minDurationSeconds) return "tooShort";
  if (seconds > requestedSeconds || seconds > maxDurationSeconds) return "tooLong";
  return null;
}

/**
 * The approval body: the duration is sent only when the approver shortened
 * it (the API defaults to the requested duration), the comment only when
 * one was entered.
 */
export function approvalBody(seconds: number, requestedSeconds: number, comment: string): { duration_seconds?: number; comment?: string } {
  const body: { duration_seconds?: number; comment?: string } = {};
  if (seconds !== requestedSeconds) body.duration_seconds = seconds;
  const c = comment.trim();
  if (c) body.comment = c;
  return body;
}

interface Dated {
  status?: unknown;
  decision_deadline?: unknown;
  created_at?: unknown;
  not_after?: unknown;
}

const time = (v: unknown): number => {
  const n = typeof v === "string" ? Date.parse(v) : Number.NaN;
  return Number.isNaN(n) ? Number.POSITIVE_INFINITY : n;
};

/**
 * The pending queue, oldest decision deadline first (ADR-0069 UI flow 2).
 * The list page loads every pending request up to its cap before sorting,
 * because the API returns newest first; other statuses keep the API's order.
 * Ties keep the API's order (newest first).
 */
export function sortPendingQueue<T extends Dated>(rows: readonly T[]): T[] {
  return [...rows].sort((a, b) => time(a.decision_deadline) - time(b.decision_deadline));
}

/** Longest comment or reason of a decision or revocation, in code points as JSON Schema counts. */
export const maxCommentLength = 500;

/** Length of the text the API receives: trimmed, counted in code points (JSON Schema maxLength). */
export function sentLength(text: string): number {
  return [...text.trim()].length;
}

/** The text cut to at most max code points with an ellipsis, never splitting a surrogate pair. */
export function shorten(text: string, max: number): string {
  const points = [...text];
  return points.length > max ? `${points.slice(0, max - 1).join("")}…` : text;
}

/**
 * The temporary grant list: active grants first, the one that ends first at
 * the top (ADR-0069 UI flow 3); the rest keep the API's order.
 */
export function sortTemporaryGrants<T extends Dated>(rows: readonly T[]): T[] {
  const active = rows.filter((r) => r.status === "active").sort((a, b) => time(a.not_after) - time(b.not_after));
  return [...active, ...rows.filter((r) => r.status !== "active")];
}

/** Seconds from now until the end of a grant, never negative; null without a valid end. */
export function remainingSeconds(notAfter: unknown, now: number = Date.now()): number | null {
  const end = time(notAfter);
  if (end === Number.POSITIVE_INFINITY) return null;
  return Math.max(0, Math.floor((end - now) / 1000));
}

/** Problem codes of the decision and revocation actions that the UI explains in words. */
export const decisionProblemCodes = [
  "self_decision_forbidden",
  "approver_idp_not_configured",
  "approver_idp_mismatch",
  "person_key_missing",
  "approval_requires_user",
  "request_not_pending",
  "request_not_requestable",
  "access_active",
  "duration_out_of_range",
  "grant_not_active",
] as const;
export type DecisionProblemCode = (typeof decisionProblemCodes)[number];

/** The known problem code of an API error, or null. */
export function decisionProblem(code: string | undefined | null): DecisionProblemCode | null {
  return code && (decisionProblemCodes as readonly string[]).includes(code) ? (code as DecisionProblemCode) : null;
}

/** Whether the request's allowed_actions offer the action to the caller. */
export function allows(item: { allowed_actions?: unknown }, action: string): boolean {
  return Array.isArray(item.allowed_actions) && item.allowed_actions.includes(action);
}

// --- approver identity provider (ADR-0069 decision 5, amendment #147) ------

/** Caller-wide reasons why no access request can be decided (AccessRequestList.decisions_blocked_reason). */
export const decisionsBlockedReasons = ["approver_idp_not_configured", "approver_idp_mismatch", "person_key_missing"] as const;
export type DecisionsBlockedReason = (typeof decisionsBlockedReasons)[number];

/**
 * The decisions_blocked_reason of a list page, or null. Absent (older
 * servers), null and unknown values all mean that nothing blocks the
 * caller as far as the UI knows.
 */
export function decisionsBlocked(page: { decisions_blocked_reason?: unknown } | null | undefined): DecisionsBlockedReason | null {
  const v = page?.decisions_blocked_reason;
  return typeof v === "string" && (decisionsBlockedReasons as readonly string[]).includes(v) ? (v as DecisionsBlockedReason) : null;
}

/** The fields of an identity provider that the approver rule reads. */
export interface ApproverIdpCandidate {
  id?: unknown;
  display_name?: unknown;
  enabled?: unknown;
  admin_client?: unknown;
}

/** Whether admin users can log in through the provider: enabled and with an admin client. */
export function canApprove(p: ApproverIdpCandidate): boolean {
  return p.enabled === true && typeof p.admin_client === "object" && p.admin_client !== null;
}

/**
 * The identity provider approvers must log in through, or null when there
 * is none (decisions then fail with approver_idp_not_configured). The same
 * rule as contracts.EffectiveApproverIdp: a configured provider counts only
 * while it can approve and is never replaced by another; while the setting
 * is unset, the only provider that can approve. `providers` must be every
 * identity provider, not one page.
 */
export function effectiveApproverIdp<P extends ApproverIdpCandidate>(configured: string | null | undefined, providers: readonly P[]): P | null {
  if (configured) {
    const p = providers.find((x) => x.id === configured);
    return p && canApprove(p) ? p : null;
  }
  const able = providers.filter(canApprove);
  return able.length === 1 ? (able[0] ?? null) : null;
}

/**
 * Why the approver identity provider setting leaves no provider that can
 * decide, for the warning on the settings page (ADR-0069 UI flow 5):
 * "ambiguous" when it is unset and more than one enabled provider allows
 * admin login, "missing", "disabled" or "noAdminClient" for a configured
 * provider. Null when the setting yields an approver provider, and also
 * when it is unset and no provider allows admin login (then nobody but
 * the break-glass account can sign in to the admin UI at all).
 */
export type ApproverIdpWarning = "ambiguous" | "missing" | "disabled" | "noAdminClient";

export function approverIdpWarning(configured: string | null | undefined, providers: readonly ApproverIdpCandidate[]): ApproverIdpWarning | null {
  if (!configured) return providers.filter(canApprove).length > 1 ? "ambiguous" : null;
  const p = providers.find((x) => x.id === configured);
  if (!p) return "missing";
  if (p.enabled !== true) return "disabled";
  if (!canApprove(p)) return "noAdminClient";
  return null;
}
