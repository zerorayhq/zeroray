// Access requests and temporary grants (FR-ADM-05, FR-POL-08 to FR-POL-10,
// priority L, ADR-0069 "UI flows, Admin UI"): the pending queue with
// approve (optionally shorter) and reject, and the temporary grants with
// revoke. Buttons follow the resource's allowed_actions, so nobody is
// offered a decision on their own request.
import { createContext, useContext, useRef, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Alert, Button, Dialog, NumberField, TextAreaField, api, isApiError, resourcePath, type Params } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { MessageKey } from "../i18n/catalog.ts";
import { useSession } from "../session.tsx";
import { refs } from "../resources/defs.tsx";
import { StateBadge } from "../resources/display.tsx";
import type { Option, RenderContext, ResourceDef } from "../resources/types.ts";
import { ResourceDetailPage, ResourceListPage } from "../pages/ResourcePages.tsx";
import { ErrorView } from "../components/ErrorView.tsx";
import { Link } from "../components/Link.tsx";
import { RefLabel } from "../components/refs.tsx";
import { approvalBody, approvalDurationProblem, allows, durationParts, durationSeconds, maxCommentLength, remainingSeconds, sentLength, shorten, sortPendingQueue, sortTemporaryGrants } from "./model.ts";
import { pendingCountKey, useDecisionsBlocked, usePendingCount } from "./pending.tsx";
import { DecisionsBlockedNotice } from "./approverIdp.tsx";

type Item = Record<string, unknown>;
type T = (key: MessageKey, params?: Params) => string;

const s = (v: unknown): string => (v === null || v === undefined ? "" : String(v));
const obj = (v: unknown): Item => (typeof v === "object" && v !== null ? (v as Item) : {});

/** A duration in seconds as "4 hours 30 minutes" in the UI language. */
export function formatDuration(t: T, seconds: unknown): string {
  if (typeof seconds !== "number") return t("common.empty");
  const { hours, minutes } = durationParts(seconds);
  const parts: string[] = [];
  if (hours > 0) parts.push(t("duration.hours", { count: hours }));
  if (minutes > 0 || hours === 0) parts.push(t("duration.minutes", { count: minutes }));
  return parts.join(" ");
}

function userName(i: Item): string {
  const u = obj(i.user);
  return s(u.display_name) || s(u.email) || s(u.subject) || s(u.id);
}

function actorName(t: T, actor: unknown): string {
  const a = obj(actor);
  if (!a.name) return t("common.empty");
  return t("access.actor", { name: s(a.name), type: t(a.type === "api_token" ? "access.actorType.api_token" : "access.actorType.admin_user") });
}

const requestStatus: Option[] = ["pending", "approved", "rejected", "cancelled", "expired"].map((v) => ({ value: v, label: `access.status.${v}` as MessageKey }));
const grantStatus: Option[] = ["active", "expired", "revoked"].map((v) => ({ value: v, label: `grant.status.${v}` as MessageKey }));

function statusBadge(options: readonly Option[], value: unknown, c: RenderContext) {
  const o = options.find((x) => x.value === value);
  return <StateBadge value={s(value)} label={o ? c.t(o.label) : s(value)} />;
}

function Justification({ text, short }: { text: unknown; short?: boolean }) {
  const v = s(text);
  // Plain text as entered in the portal (line feeds kept); never markup.
  const shown = short ? shorten(v, 140) : v;
  return (
    <span className="justification" title={short && shown !== v ? v : undefined}>
      {shown}
    </span>
  );
}

// --- notices on the list page ----------------------------------------------

const NoticeContext = createContext<(message: string) => void>(() => undefined);

function NoticeArea({ children }: { children: (notice: ReactNode) => ReactNode }) {
  const [message, setMessage] = useState<string | null>(null);
  return (
    <NoticeContext.Provider value={setMessage}>
      {children(
        message ? (
          <Alert tone="success" testId="action-result">
            <p>{message}</p>
          </Alert>
        ) : null,
      )}
    </NoticeContext.Provider>
  );
}

// --- approve and reject ------------------------------------------------------

function useAfterDecision() {
  const qc = useQueryClient();
  return (id: string, collection: "/access-requests" | "/temporary-grants" = "/access-requests") => {
    void qc.invalidateQueries({ queryKey: ["item", collection, id] });
    void qc.invalidateQueries({ queryKey: ["list", "/access-requests"] });
    void qc.invalidateQueries({ queryKey: pendingCountKey });
    void qc.invalidateQueries({ queryKey: ["list", "/temporary-grants"] });
  };
}

/**
 * After a 403 of a decision the caller may have become unable to decide any
 * request (for example the approver identity provider setting changed):
 * reload the queue summary at once so the notice above the queue says why.
 * The rows and the request are reloaded only when the dialog closes, since
 * their emptied allowed_actions would unmount the open dialog with its
 * error text and focus.
 */
function useAfterRefusal(onRefused: () => void) {
  const qc = useQueryClient();
  return (e: unknown) => {
    if (isApiError(e, 403)) {
      void qc.invalidateQueries({ queryKey: pendingCountKey });
      onRefused();
    }
  };
}

/** Over-long comment or reason: the API counts the trimmed text in code points (maxLength 500). */
function lengthError(t: T, text: string): string | undefined {
  return sentLength(text) > maxCommentLength ? t("form.error.maxLength", { max: maxCommentLength }) : undefined;
}

/**
 * The error of a decision or revocation, with a reload prompt when the
 * resource changed meanwhile (412).
 */
function DecisionError({ error, onReload, grant }: { error: unknown; onReload: () => void; grant?: boolean }) {
  const { t } = useI18n();
  if (isApiError(error, 412)) {
    return (
      <Alert tone="warning" title={t(grant ? "conflict.revokeTitle" : "conflict.decisionTitle")} testId="decision-conflict">
        <p>{t(grant ? "conflict.revokeText" : "conflict.decisionText")}</p>
        <p>
          <Button variant="primary" onClick={onReload} data-testid="decision-reload">
            {t("conflict.reload")}
          </Button>
        </p>
      </Alert>
    );
  }
  return <ErrorView error={error} />;
}

function ApproveDialog({ item, onClose, onDone, onRefused }: { item: Item; onClose: () => void; onDone: (message: string) => void; onRefused: () => void }) {
  const { t } = useI18n();
  const after = useAfterDecision();
  const refused = useAfterRefusal(onRefused);
  const requested = typeof item.requested_duration_seconds === "number" ? item.requested_duration_seconds : 0;
  const initial = durationParts(requested);
  const [hours, setHours] = useState<number | null>(initial.hours);
  const [minutes, setMinutes] = useState<number | null>(initial.minutes);
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const seconds = durationSeconds(hours, minutes);
  const problem = approvalDurationProblem(seconds, requested);
  const requestedText = formatDuration(t, requested);
  const durationError = problem ? t(`access.durationError.${problem}`, { duration: requestedText }) : undefined;
  const commentError = lengthError(t, comment);
  const id = s(item.id);
  const hintId = `approve-hint-${id}`;
  const errorId = `approve-duration-error-${id}`;
  const run = async () => {
    if (problem || commentError || seconds === null) return;
    setBusy(true);
    setError(null);
    try {
      await api.post(resourcePath("/access-requests", id, ":approve"), approvalBody(seconds, requested, comment), s(item.etag) || undefined);
      after(id);
      onDone(t("access.approved"));
    } catch (e) {
      setError(e);
      refused(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog
      open
      title={t("access.approveTitle")}
      onClose={onClose}
      testId="approve-dialog"
      actions={
        <>
          <Button variant="primary" busy={busy} disabled={!!problem || !!commentError} onClick={() => void run()} data-testid="approve-confirm">
            {t("access.approve")}
          </Button>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
        </>
      }
    >
      <p>{t("access.summary", { user: userName(item), application: s(item.application_name), duration: requestedText })}</p>
      <p className="justification">{s(item.justification)}</p>
      {error ? (
        <DecisionError
          error={error}
          onReload={() => {
            after(id);
            onClose();
          }}
        />
      ) : null}
      <fieldset className="duration-fields" aria-describedby={durationError ? `${hintId} ${errorId}` : hintId} data-testid="approve-duration">
        <legend>{t("access.durationLegend")}</legend>
        <p className="muted" id={hintId}>
          {t("access.durationHint", { duration: requestedText })}
        </p>
        <div className="inline-fields">
          <NumberField label={t("access.hours")} value={hours} min={0} max={720} onChange={setHours} testId="approve-hours" />
          <NumberField label={t("access.minutes")} value={minutes} min={0} max={59} onChange={setMinutes} testId="approve-minutes" />
        </div>
        {durationError ? (
          <p className="ok-error" role="alert" id={errorId} data-testid="approve-duration-error">
            {durationError}
          </p>
        ) : null}
      </fieldset>
      <TextAreaField label={t("access.commentLabel")} hint={t("access.commentHint")} value={comment} onChange={setComment} rows={3} error={commentError} testId="approve-comment" />
    </Dialog>
  );
}

function RejectDialog({ item, onClose, onDone, onRefused }: { item: Item; onClose: () => void; onDone: (message: string) => void; onRefused: () => void }) {
  const { t } = useI18n();
  const after = useAfterDecision();
  const refused = useAfterRefusal(onRefused);
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const commentError = lengthError(t, comment);
  const id = s(item.id);
  const run = async () => {
    if (commentError) return;
    setBusy(true);
    setError(null);
    try {
      const c = comment.trim();
      await api.post(resourcePath("/access-requests", id, ":reject"), c ? { comment: c } : {}, s(item.etag) || undefined);
      after(id);
      onDone(t("access.rejected"));
    } catch (e) {
      setError(e);
      refused(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog
      open
      title={t("access.rejectTitle")}
      onClose={onClose}
      testId="reject-dialog"
      actions={
        <>
          <Button variant="danger" busy={busy} disabled={!!commentError} onClick={() => void run()} data-testid="reject-confirm">
            {t("access.reject")}
          </Button>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
        </>
      }
    >
      <p>{t("access.summary", { user: userName(item), application: s(item.application_name), duration: formatDuration(t, item.requested_duration_seconds) })}</p>
      {error ? (
        <DecisionError
          error={error}
          onReload={() => {
            after(id);
            onClose();
          }}
        />
      ) : null}
      <TextAreaField label={t("access.commentLabel")} hint={t("access.commentHint")} value={comment} onChange={setComment} rows={3} error={commentError} testId="reject-comment" />
    </Dialog>
  );
}

/**
 * Approve and reject buttons of one request, as allowed_actions offers them
 * to the caller. On the detail page a pending request the caller may not
 * decide (for example their own) says so.
 */
export function AccessRequestActions({ item, onDone, inRow }: { item: Item; onDone: (message: string) => void; inRow?: boolean }) {
  const { t } = useI18n();
  const { can } = useSession();
  const qc = useQueryClient();
  const [open, setOpen] = useState<"approve" | "reject" | null>(null);
  // Set by a 403 in an open dialog: the rows are reloaded when it closes.
  const refusedRef = useRef(false);
  const close = () => {
    setOpen(null);
    if (refusedRef.current) {
      refusedRef.current = false;
      void qc.invalidateQueries({ queryKey: ["item", "/access-requests", s(item.id)] });
      void qc.invalidateQueries({ queryKey: ["list", "/access-requests"] });
    }
  };
  const onRefused = () => {
    refusedRef.current = true;
  };
  const mayApprove = can("approveAccessRequest") && allows(item, "approve");
  const mayReject = can("rejectAccessRequest") && allows(item, "reject");
  const decider = can("approveAccessRequest") || can("rejectAccessRequest");
  const blocked = useDecisionsBlocked().data ?? null;
  if (!mayApprove && !mayReject) {
    if (!inRow && decider && item.status === "pending") {
      // A caller-wide refusal (decisions_blocked_reason) says why, not "for example your own".
      if (blocked) return <DecisionsBlockedNotice compact />;
      return (
        <p className="muted" data-testid="no-decision">
          {t("access.noDecision")}
        </p>
      );
    }
    return null;
  }
  const done = (m: string) => {
    setOpen(null);
    onDone(m);
  };
  return (
    <span className="row-actions">
      {mayApprove ? (
        <Button variant="primary" onClick={() => setOpen("approve")} data-testid="approve" aria-label={inRow ? t("access.approveFor", { user: userName(item), application: s(item.application_name) }) : undefined}>
          {t("access.approve")}
        </Button>
      ) : null}
      {mayReject ? (
        <Button onClick={() => setOpen("reject")} data-testid="reject" aria-label={inRow ? t("access.rejectFor", { user: userName(item), application: s(item.application_name) }) : undefined}>
          {t("access.reject")}
        </Button>
      ) : null}
      {open === "approve" ? <ApproveDialog item={item} onClose={close} onDone={done} onRefused={onRefused} /> : null}
      {open === "reject" ? <RejectDialog item={item} onClose={close} onDone={done} onRefused={onRefused} /> : null}
    </span>
  );
}

function RevokeDialog({ item, onClose, onDone }: { item: Item; onClose: () => void; onDone: (message: string) => void }) {
  const { t } = useI18n();
  const after = useAfterDecision();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const reasonError = lengthError(t, reason);
  const empty = reason.trim() === "";
  const id = s(item.id);
  const run = async () => {
    if (empty || reasonError) return;
    setBusy(true);
    setError(null);
    try {
      await api.post(resourcePath("/temporary-grants", id, ":revoke"), { reason: reason.trim() }, s(item.etag) || undefined);
      after(id, "/temporary-grants");
      onDone(t("grant.revoked"));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog
      open
      title={t("grant.revoke")}
      onClose={onClose}
      testId="action-dialog-revoke"
      actions={
        <>
          <Button variant="danger" busy={busy} disabled={empty || !!reasonError} onClick={() => void run()} data-testid="action-confirm">
            {t("grant.revoke")}
          </Button>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
        </>
      }
    >
      {error ? (
        <DecisionError
          grant
          error={error}
          onReload={() => {
            after(id, "/temporary-grants");
            onClose();
          }}
        />
      ) : null}
      <p>{t("grant.revokeConfirm")}</p>
      <TextAreaField
        label={t("grant.revokeReasonLabel")}
        value={reason}
        onChange={setReason}
        required
        requiredMark={t("form.requiredMark")}
        rows={3}
        error={reasonError}
        testId="action-reason"
      />
    </Dialog>
  );
}

/** The revoke button of an active grant, as allowed_actions offers it to the caller. */
function RevokeAction({ item, onDone }: { item: Item; onDone: (message: string) => void }) {
  const { t } = useI18n();
  const { can } = useSession();
  const [open, setOpen] = useState(false);
  if (!can("revokeTemporaryGrant") || !allows(item, "revoke")) return null;
  return (
    <>
      <Button variant="danger" onClick={() => setOpen(true)} data-testid="action-revoke">
        {t("grant.revoke")}
      </Button>
      {open ? (
        <RevokeDialog
          item={item}
          onClose={() => setOpen(false)}
          onDone={(m) => {
            setOpen(false);
            onDone(m);
          }}
        />
      ) : null}
    </>
  );
}

function RowActions({ item }: { item: Item }) {
  const notice = useContext(NoticeContext);
  return <AccessRequestActions item={item} onDone={notice} inRow />;
}

// --- definitions -------------------------------------------------------------

const userDetails = [
  { label: "access.requester", render: (i: Item) => userName(i) },
  { label: "field.email", render: (i: Item) => s(obj(i.user).email), when: (i: Item) => !!obj(i.user).email },
  { label: "field.subject", render: (i: Item) => s(obj(i.user).subject) },
  { label: "field.identityProvider", render: (i: Item) => <IdpLabel id={s(obj(i.user).idp_id)} /> },
] as const;

function IdpLabel({ id }: { id: string }) {
  const { can } = useSession();
  // An Access Approver may not list identity providers: the ID is shown instead.
  if (!can(refs.identityProviders.op)) return <span>{id}</span>;
  return <RefLabel source={refs.identityProviders} id={id} />;
}

function ApplicationLabel({ item }: { item: Item }) {
  const { can } = useSession();
  const name = s(item.application_name) || s(item.application_id);
  // Applications are not readable by an Access Approver; the name is a snapshot.
  if (!can("getApplication")) return <span>{name}</span>;
  return <Link href={`/applications/${encodeURIComponent(s(item.application_id))}`}>{name}</Link>;
}

export const accessRequests: ResourceDef<Item> = {
  key: "access-requests",
  collection: "/access-requests",
  title: "nav.accessRequests",
  singular: "resource.accessRequest",
  help: "access-requests",
  ops: { list: "listAccessRequests", get: "getAccessRequest" },
  name: (i) => (s(i.application_name) ? `${userName(i)} · ${s(i.application_name)}` : s(i.id)),
  // The pending queue is loaded in full (up to 1,000 rows) and sorted by
  // decision deadline; the API returns newest first, so a partial load would
  // miss the requests whose deadline comes first. Other statuses page.
  loadAll: {
    when: (v) => v.status === "pending",
    sort: sortPendingQueue,
    // pending_count counts the whole installation, so it bounds the list only without other filters.
    expected: (page, v) => (!v.user_id && !v.application_id && typeof page.pending_count === "number" ? page.pending_count : undefined),
    incomplete: "access.queueIncomplete",
  },
  columns: [
    { key: "user", header: "access.requester", render: (i) => userName(i), primary: true },
    { key: "application", header: "field.application", render: (i) => s(i.application_name) },
    { key: "duration", header: "access.requestedDuration", render: (i, c) => formatDuration(c.t, i.requested_duration_seconds) },
    { key: "justification", header: "access.justification", render: (i) => <Justification text={i.justification} short /> },
    { key: "deadline", header: "access.deadline", render: (i, c) => c.dt(s(i.decision_deadline)) },
    { key: "status", header: "field.status", render: (i, c) => statusBadge(requestStatus, i.status, c) },
    { key: "actions", header: "access.actions", render: (i) => <RowActions item={i} /> },
  ],
  filters: [
    { param: "status", label: "field.status", kind: "select", options: requestStatus, initial: "pending" },
    { param: "user_id", label: "access.userId", kind: "id" },
    { param: "application_id", label: "field.application", kind: "ref", ref: refs.applications },
  ],
  fields: [],
  details: [
    ...userDetails,
    { label: "field.application", render: (i) => <ApplicationLabel item={i} /> },
    { label: "field.status", render: (i, c) => statusBadge(requestStatus, i.status, c) },
    { label: "access.requestedDuration", render: (i, c) => formatDuration(c.t, i.requested_duration_seconds) },
    { label: "access.approvedDuration", render: (i, c) => formatDuration(c.t, i.approved_duration_seconds), when: (i) => typeof i.approved_duration_seconds === "number" },
    { label: "access.justification", render: (i) => <Justification text={i.justification} /> },
    { label: "field.createdAt", render: (i, c) => c.dt(s(i.created_at)) },
    { label: "access.deadline", render: (i, c) => c.dt(s(i.decision_deadline)) },
    { label: "access.decidedAt", render: (i, c) => c.dt(s(i.decided_at)), when: (i) => !!i.decided_at },
    { label: "access.decidedBy", render: (i, c) => actorName(c.t, i.decided_by), when: (i) => !!i.decided_by },
    { label: "access.comment", render: (i) => <Justification text={i.decision_comment} />, when: (i) => !!i.decision_comment },
    {
      label: "access.grant",
      render: (i, c) => (
        <Link href={`/temporary-grants/${encodeURIComponent(s(i.temporary_grant_id))}`} data-testid="grant-link">
          {c.t("access.openGrant")}
        </Link>
      ),
      when: (i) => !!i.temporary_grant_id,
    },
  ],
  headerExtra: (item, done) => <AccessRequestActions key={s(item.etag)} item={item} onDone={done} />,
};

function Remaining({ item }: { item: Item }) {
  const { t } = useI18n();
  if (item.status !== "active") return <span>{t("grant.ended")}</span>;
  const left = remainingSeconds(item.not_after);
  if (left === null) return <span>{t("common.empty")}</span>;
  if (left === 0) return <span>{t("grant.ended")}</span>;
  // Rounded up to whole minutes, so "0 minutes" is never shown for an active grant.
  return <span>{t("grant.remainingValue", { duration: formatDuration(t, Math.ceil(left / 60) * 60) })}</span>;
}

export const temporaryGrants: ResourceDef<Item> = {
  key: "temporary-grants",
  collection: "/temporary-grants",
  title: "nav.temporaryGrants",
  singular: "resource.temporaryGrant",
  help: "temporary-grants",
  ops: { list: "listTemporaryGrants", get: "getTemporaryGrant" },
  name: (i) => (s(i.application_name) ? `${userName(i)} · ${s(i.application_name)}` : s(i.id)),
  sortRows: sortTemporaryGrants,
  columns: [
    { key: "user", header: "field.user", render: (i) => userName(i), primary: true },
    { key: "application", header: "field.application", render: (i) => s(i.application_name) },
    { key: "status", header: "field.status", render: (i, c) => statusBadge(grantStatus, i.status, c) },
    { key: "from", header: "field.notBefore", render: (i, c) => c.dt(s(i.not_before)) },
    { key: "to", header: "field.notAfter", render: (i, c) => c.dt(s(i.not_after)) },
    { key: "remaining", header: "grant.remaining", render: (i) => <Remaining item={i} /> },
  ],
  filters: [
    { param: "status", label: "field.status", kind: "select", options: grantStatus },
    { param: "user_id", label: "access.userId", kind: "id" },
    { param: "application_id", label: "field.application", kind: "ref", ref: refs.applications },
  ],
  fields: [],
  details: [
    { label: "field.user", render: (i) => userName(i) },
    { label: "field.email", render: (i) => s(obj(i.user).email), when: (i) => !!obj(i.user).email },
    { label: "field.subject", render: (i) => s(obj(i.user).subject) },
    { label: "field.application", render: (i) => <ApplicationLabel item={i} /> },
    { label: "field.status", render: (i, c) => statusBadge(grantStatus, i.status, c) },
    { label: "field.notBefore", render: (i, c) => c.dt(s(i.not_before)) },
    { label: "field.notAfter", render: (i, c) => c.dt(s(i.not_after)) },
    { label: "grant.remaining", render: (i) => <Remaining item={i} /> },
    { label: "grant.approvedBy", render: (i, c) => actorName(c.t, i.approved_by) },
    { label: "field.revokedAt", render: (i, c) => c.dt(s(i.revoked_at)), when: (i) => !!i.revoked_at },
    { label: "grant.revokedBy", render: (i, c) => actorName(c.t, i.revoked_by), when: (i) => !!i.revoked_by },
    { label: "grant.revokeReason", render: (i) => <Justification text={i.revoke_reason} />, when: (i) => !!i.revoke_reason },
    {
      label: "access.request",
      render: (i, c) => (
        <Link href={`/access-requests/${encodeURIComponent(s(i.access_request_id))}`} data-testid="request-link">
          {c.t("access.openRequest")}
        </Link>
      ),
    },
  ],
  // Revoke has its own dialog: the 500-character reason limit and the reload prompt on 412.
  headerExtra: (item, done) => <RevokeAction key={s(item.etag)} item={item} onDone={done} />,
};

// --- pages -------------------------------------------------------------------

function QueueIntro({ notice }: { notice: ReactNode }) {
  const { t } = useI18n();
  const pending = usePendingCount();
  return (
    <>
      <p className="muted">{t("access.queueLead")}</p>
      <DecisionsBlockedNotice />
      {typeof pending.data === "number" && pending.data > 0 ? (
        <p data-testid="pending-summary">{t("access.pendingSummary", { count: pending.data })}</p>
      ) : null}
      {notice}
    </>
  );
}

export function AccessRequestsPage() {
  return <NoticeArea>{(notice) => <ResourceListPage def={accessRequests} intro={<QueueIntro notice={notice} />} />}</NoticeArea>;
}

export function AccessRequestPage({ id }: { id: string }) {
  return <ResourceDetailPage def={accessRequests} id={id} />;
}

export function TemporaryGrantsPage() {
  const { t } = useI18n();
  return <ResourceListPage def={temporaryGrants} intro={<p className="muted">{t("grant.lead")}</p>} />;
}

export function TemporaryGrantPage({ id }: { id: string }) {
  return <ResourceDetailPage def={temporaryGrants} id={id} />;
}
