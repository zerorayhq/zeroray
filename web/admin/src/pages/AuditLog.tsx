// Audit log search and chain verification (FR-AUD-01 to FR-AUD-03,
// section 5.10). Read only for every role: no API changes or deletes
// entries. Events link to their session's recording for the roles that may
// replay recordings (FR-REC-04, issue #49).
import { useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Alert, Button, Spinner, TextField, api, resourcePath } from "@zeroray/ui-kit";
import type { admin } from "@zeroray/api";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { MessageKey } from "../i18n/catalog.ts";
import { useSession } from "../session.tsx";
import type { ColumnDef, ResourceDef } from "../resources/types.ts";
import { listHref, offsetSeconds, recordingAt, recordingHref, recordingIdOf, sessionIdOf } from "../recording/links.ts";
import { formatDuration } from "../recording/parse.ts";
import { enumOptions } from "../resources/defs.tsx";
import { fromLocalInput } from "../resources/form.ts";
import { ResourceListPage } from "./ResourcePages.tsx";
import { PageHeader } from "../components/PageHeader.tsx";
import { PermissionPage } from "../components/PermissionPage.tsx";
import { ErrorView } from "../components/ErrorView.tsx";
import { Link } from "../components/Link.tsx";
import { StateBadge } from "../resources/display.tsx";

type AuditEvent = admin.components["schemas"]["AuditEvent"];
type Verification = admin.components["schemas"]["ChainVerification"];
type Recording = admin.components["schemas"]["Recording"];
type Item = Record<string, unknown>;

const s = (v: unknown) => (v === null || v === undefined ? "" : String(v));
const ev = (i: Item) => i as unknown as AuditEvent;
const party = (p: unknown): string => {
  if (typeof p !== "object" || p === null) return "";
  const o = p as Record<string, unknown>;
  return s(o.name ?? o.display_name ?? o.id);
};

export const auditEvents: ResourceDef<Item> = {
  key: "audit-events",
  collection: "/audit-events",
  title: "nav.auditEvents",
  singular: "resource.auditEvent",
  help: "audit-events",
  ops: { list: "listAuditEvents", get: "getAuditEvent" },
  name: (i) => `${s(ev(i).class)}.${s(ev(i).action)}`,
  columns: [
    { key: "time", header: "field.time", render: (i, c) => c.dt(ev(i).time), primary: true },
    { key: "class", header: "field.auditClass", render: (i, c) => c.t(`enum.auditClass.${ev(i).class}` as MessageKey) },
    { key: "action", header: "field.action", render: (i) => <code>{`${ev(i).class}.${ev(i).action}`}</code> },
    { key: "outcome", header: "field.outcome", render: (i) => <StateBadge value={ev(i).outcome} label={ev(i).outcome} /> },
    { key: "actor", header: "field.actor", render: (i) => party(ev(i).actor) },
    { key: "target", header: "field.target", render: (i) => party(ev(i).target) },
  ],
  filters: [
    { param: "class", label: "field.auditClass", kind: "select", options: enumOptions.auditClass },
    { param: "action", label: "field.action", kind: "text" },
    { param: "outcome", label: "field.outcome", kind: "text" },
    { param: "actor_id", label: "field.actorId", kind: "text" },
    { param: "target_id", label: "field.targetId", kind: "text" },
    { param: "session_id", label: "field.session", kind: "id" },
    { param: "from", label: "field.from", kind: "datetime" },
    { param: "to", label: "field.to", kind: "datetime" },
  ],
  fields: [],
};

function VerifyChain() {
  const { t, dt } = useI18n();
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<Verification | null>(null);
  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await api.get<Verification>("/audit-events:verify", { from: fromLocalInput(from), to: fromLocalInput(to) });
      setResult(r.data);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <section className="panel" aria-labelledby="verify-title" data-testid="verify-chain">
      <h2 id="verify-title">{t("audit.verifyTitle")}</h2>
      <p className="muted">{t("audit.verifyLead")}</p>
      <div className="inline-fields">
        <TextField label={t("field.from")} type="datetime-local" value={from} onChange={setFrom} testId="verify-from" />
        <TextField label={t("field.to")} type="datetime-local" value={to} onChange={setTo} testId="verify-to" />
      </div>
      <Button variant="primary" busy={busy} onClick={() => void run()} data-testid="verify-run">
        {t("audit.verify")}
      </Button>
      {error ? <ErrorView error={error} /> : null}
      {result ? (
        <Alert tone={result.valid ? "success" : "danger"} title={result.valid ? t("audit.chainValid") : t("audit.chainBroken")} testId="verify-result">
          <p>{t("audit.checked", { count: result.checked_events, time: dt(result.verified_at) })}</p>
          {result.broken_at ? (
            <p>
              {t("audit.brokenAt", { reason: t(`audit.broken.${result.broken_at.reason}` as MessageKey) })}{" "}
              <Link href={`/audit-events/${encodeURIComponent(result.broken_at.event_id)}`}>{result.broken_at.event_id}</Link>
            </p>
          ) : null}
          {result.checkpoint ? <p>{t(result.checkpoint.signature_valid ? "audit.checkpointValid" : "audit.checkpointInvalid", { time: dt(result.checkpoint.time) })}</p> : null}
        </Alert>
      ) : null}
    </section>
  );
}

/**
 * The session whose recordings an event may link to: only access events,
 * the class that describes a user's remote session (IF-8). Shared by the
 * list column and the event page, so both agree.
 */
function sessionRecordingFallback(e: AuditEvent): string | null {
  return e.class === "access" ? sessionIdOf(e) : null;
}

/** Recordings of a session that the event page looks at; more are a list link. */
const SESSION_RECORDINGS_PAGE = 50;

/**
 * The recording column (issue #49), only for roles that may open
 * recordings (FR-REC-04): a direct link when the event names its recording,
 * otherwise the recordings of the event's session for access events.
 */
const recordingColumn: ColumnDef<Item> = {
  key: "recording",
  header: "field.recording",
  render: (i, c) => {
    const direct = recordingIdOf(ev(i));
    if (direct) {
      return (
        <Link href={recordingHref(direct)} data-testid="audit-recording-link">
          {c.t("audit.openRecording")}
        </Link>
      );
    }
    const session = sessionRecordingFallback(ev(i));
    if (session) {
      return (
        <Link href={listHref("/recordings", { session_id: session })} data-testid="audit-session-recordings-link">
          {c.t("audit.sessionRecordings")}
        </Link>
      );
    }
    return "";
  },
};

const auditEventsWithRecordings: ResourceDef<Item> = { ...auditEvents, columns: [...auditEvents.columns, recordingColumn] };

export function AuditLog() {
  const { can } = useSession();
  return <ResourceListPage def={can("listRecordings") ? auditEventsWithRecordings : auditEvents} intro={can("verifyAuditChain") ? <VerifyChain /> : null} />;
}

/**
 * The recording of an audit event (issue #49): the one it names, or the one
 * of its session that was running at the event time, opened at that moment;
 * with several candidates, the session's recordings list.
 */
function EventRecording({ event }: { event: AuditEvent }) {
  const { t, dt } = useI18n();
  const direct = recordingIdOf(event);
  const session = direct === null ? sessionRecordingFallback(event) : null;
  const byId = useQuery({
    queryKey: ["item", "/recordings", direct],
    enabled: direct !== null,
    retry: false,
    queryFn: async () => (await api.get<Recording>(resourcePath("/recordings", direct ?? ""))).data,
  });
  const bySession = useQuery({
    // Not the list page's key: that one caches pages of an infinite query.
    queryKey: ["list", "/recordings", "of-session", session],
    enabled: direct === null && session !== null,
    queryFn: async () => {
      const page = (await api.get<{ items: Recording[]; next_cursor?: string | null }>("/recordings", { session_id: session ?? "", limit: SESSION_RECORDINGS_PAGE })).data;
      return { items: page.items, more: !!page.next_cursor };
    },
  });
  if (direct === null && session === null) return null;
  let body: ReactNode;
  if (direct !== null) {
    if (byId.isPending) body = <Spinner label={t("common.loading")} />;
    else if (byId.data) {
      const at = offsetSeconds(event.time, byId.data);
      body = <RecordingLink rec={byId.data} seconds={at} />;
    } else body = <p className="muted" data-testid="event-recording-gone">{t("audit.recordingUnavailable")}</p>;
  } else if (bySession.isPending) body = <Spinner label={t("common.loading")} />;
  else if (bySession.error) body = <ErrorView error={bySession.error} />;
  else {
    const recs = bySession.data?.items ?? [];
    const more = bySession.data?.more ?? false;
    const hit = recordingAt(event.time, recs);
    body = (
      <>
        {hit ? <RecordingLink rec={hit} seconds={offsetSeconds(event.time, hit)} /> : null}
        {recs.length === 0 ? (
          <p className="muted" data-testid="event-no-recording">{t("audit.noRecording")}</p>
        ) : (
          <p>
            <Link href={listHref("/recordings", { session_id: session })} data-testid="event-session-recordings">
              {more ? t("audit.sessionRecordingsMore", { count: recs.length }) : t("audit.sessionRecordingsCount", { count: recs.length })}
            </Link>
          </p>
        )}
      </>
    );
  }
  return (
    <section className="panel" aria-labelledby="event-recording-title" data-testid="event-recording">
      <h2 id="event-recording-title">{t("field.recording")}</h2>
      {body}
      {byId.data || (bySession.data?.items.length ?? 0) > 0 ? <p className="muted">{dt(event.time)}</p> : null}
    </section>
  );
}

function RecordingLink({ rec, seconds }: { rec: Recording; seconds: number | null }) {
  const { t, dt } = useI18n();
  const name = `${rec.application.name ?? ""} · ${rec.user.display_name ?? rec.user.subject ?? ""} · ${dt(rec.started_at)}`;
  return (
    <p>
      <Link href={recordingHref(rec.id, seconds)} data-testid="event-recording-link">
        {seconds !== null ? t("audit.openRecordingAt", { time: formatDuration(seconds * 1000) }) : t("audit.openRecording")}
      </Link>{" "}
      <span className="muted">{name}</span>
    </p>
  );
}

export function AuditEventPage({ id }: { id: string }) {
  const { t, dt } = useI18n();
  const { can } = useSession();
  const q = useQuery({ queryKey: ["item", "/audit-events", id], enabled: can("getAuditEvent"), queryFn: async () => (await api.get<AuditEvent>(resourcePath("/audit-events", id))).data });
  if (!can("getAuditEvent")) return <PermissionPage />;
  if (q.isPending) return <Spinner label={t("common.loading")} />;
  if (q.error) return <ErrorView error={q.error} />;
  const e = q.data;
  const row = (label: MessageKey, value: string) =>
    value ? (
      <div>
        <dt>{t(label)}</dt>
        <dd>{value}</dd>
      </div>
    ) : null;
  return (
    <section data-testid="detail-audit-events">
      <p className="breadcrumb">
        <Link href="/audit-events">{t("nav.auditEvents")}</Link>
      </p>
      <PageHeader title={`${e.class}.${e.action}`} />
      <dl className="details" data-testid="details">
        {row("field.time", dt(e.time))}
        {row("field.outcome", e.outcome)}
        {row("field.actor", party(e.actor))}
        {row("field.target", party(e.target))}
        {row("field.session", s(e.session_id))}
        {e.session_id && can("getSession") ? (
          <div>
            <dt>{t("audit.sessionLinks")}</dt>
            <dd>
              <Link href={`/sessions/${encodeURIComponent(e.session_id)}`} data-testid="event-session-link">
                {t("audit.openSession")}
              </Link>{" "}
              ·{" "}
              <Link href={listHref("/audit-events", { session_id: e.session_id })} data-testid="event-session-audit">
                {t("audit.sessionEvents")}
              </Link>
            </dd>
          </div>
        ) : null}
        {row("field.requestId", s(e.request_id))}
        {row("field.component", s(e.component))}
        {row("field.hash", e.hash)}
        {row("field.prevHash", s(e.prev_hash))}
      </dl>
      {can("getRecording") ? <EventRecording event={e} /> : null}
      <h2>{t("audit.raw")}</h2>
      <pre className="json-view" tabIndex={0} data-testid="audit-json">
        {JSON.stringify(e, null, 2)}
      </pre>
    </section>
  );
}
