// Session recordings (FR-REC-04, section 5.12): search by user, application,
// session and time (filters in the URL, so lists can be linked to), details
// with integrity state, replay in the player, links to the audit trail,
// export and deletion. Auditors and System Administrators only (section 5.9); a Policy
// Administrator gets the permission page.
import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Button, Dialog, Spinner, api, navigate, requestRaw, resourcePath, useLocation } from "@zeroray/ui-kit";
import type { admin } from "@zeroray/api";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { useSession } from "../session.tsx";
import type { ResourceDef } from "../resources/types.ts";
import { refs } from "../resources/defs.tsx";
import type { MessageKey } from "../i18n/catalog.ts";
import { StateBadge } from "../resources/display.tsx";
import { ResourceListPage } from "./ResourcePages.tsx";
import { PageHeader } from "../components/PageHeader.tsx";
import { PermissionPage } from "../components/PermissionPage.tsx";
import { ErrorView } from "../components/ErrorView.tsx";
import { Link } from "../components/Link.tsx";
import { Flash, setFlash } from "../components/flash.tsx";
import { Player } from "../recording/Player.tsx";
import { formatDuration } from "../recording/parse.ts";
import { auditDuringRecordingHref, listHref, parseOffsetParam } from "../recording/links.ts";

type Recording = admin.components["schemas"]["Recording"];
type Item = Record<string, unknown>;

const s = (v: unknown) => (v === null || v === undefined ? "" : String(v));
const rec = (i: Item) => i as unknown as Recording;

function sizeText(bytes: number): string {
  if (bytes >= 1 << 30) return `${(bytes / (1 << 30)).toFixed(1)} GiB`;
  if (bytes >= 1 << 20) return `${(bytes / (1 << 20)).toFixed(1)} MiB`;
  if (bytes >= 1 << 10) return `${(bytes / (1 << 10)).toFixed(1)} KiB`;
  return `${bytes} B`;
}

/** Length of a finished recording as "m:ss" or "h:mm:ss"; empty while it runs. */
export function durationText(startedAt: string, endedAt: string | null | undefined): string {
  if (!endedAt) return "";
  const ms = Date.parse(endedAt) - Date.parse(startedAt);
  return Number.isNaN(ms) || ms < 0 ? "" : formatDuration(ms);
}

export const recordings: ResourceDef<Item> = {
  key: "recordings",
  collection: "/recordings",
  title: "nav.recordings",
  singular: "resource.recording",
  help: "recordings",
  ops: { list: "listRecordings", get: "getRecording", remove: "deleteRecording" },
  name: (i) => `${s(rec(i).application?.name)} · ${s(rec(i).user?.display_name ?? rec(i).user?.subject)}`,
  columns: [
    { key: "started", header: "field.startedAt", render: (i, c) => c.dt(rec(i).started_at), primary: true },
    // User and application link to the list filtered by them (issue #49).
    {
      key: "user",
      header: "field.user",
      render: (i, c) => {
        const text = s(rec(i).user?.display_name ?? rec(i).user?.subject);
        // Without an ID the link would show the unfiltered list: plain text instead.
        const id = rec(i).user?.id;
        return id ? (
          <Link href={listHref("/recordings", { user_id: id })} title={c.t("recording.filterByUser")} data-testid="filter-by-user">
            {text}
          </Link>
        ) : (
          text
        );
      },
    },
    {
      key: "app",
      header: "field.application",
      render: (i, c) => {
        const text = s(rec(i).application?.name);
        const id = rec(i).application?.id;
        return id ? (
          <Link href={listHref("/recordings", { application_id: id })} title={c.t("recording.filterByApplication")} data-testid="filter-by-application">
            {text}
          </Link>
        ) : (
          text
        );
      },
    },
    { key: "protocol", header: "field.protocol", render: (i, c) => c.t(`enum.protocol.${rec(i).application?.protocol}` as MessageKey) },
    { key: "ended", header: "field.endedAt", render: (i, c) => c.dt(rec(i).ended_at) },
    { key: "duration", header: "field.duration", render: (i) => durationText(rec(i).started_at, rec(i).ended_at) },
    { key: "state", header: "field.state", render: (i, c) => <StateBadge value={rec(i).state} label={c.t(`enum.recordingState.${rec(i).state}` as MessageKey)} /> },
  ],
  filters: [
    { param: "application_id", label: "field.application", kind: "ref", ref: refs.applications },
    { param: "user_id", label: "field.userId", kind: "id" },
    { param: "session_id", label: "field.sessionId", kind: "id" },
    { param: "from", label: "field.from", kind: "datetime" },
    { param: "to", label: "field.to", kind: "datetime" },
  ],
  fields: [],
};

export function RecordingsPage() {
  return <ResourceListPage def={recordings} />;
}

export function RecordingPage({ id }: { id: string }) {
  const { t, dt } = useI18n();
  const { can } = useSession();
  const { query } = useLocation();
  // ?t=<seconds> opens the player at that offset (links from audit events).
  const startAt = parseOffsetParam(query.get("t"));
  const qc = useQueryClient();
  const [confirm, setConfirm] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [exportError, setExportError] = useState<unknown>(null);
  const [exporting, setExporting] = useState(false);
  const allowed = can("getRecording");
  const q = useQuery({ queryKey: ["item", "/recordings", id], enabled: allowed, queryFn: async () => (await api.get<Recording>(resourcePath("/recordings", id))).data });
  if (!allowed) return <PermissionPage />;
  if (q.isPending) return <Spinner label={t("common.loading")} />;
  if (q.error) return <ErrorView error={q.error} />;
  const r = q.data;

  const doExport = async () => {
    setExporting(true);
    setExportError(null);
    try {
      const res = await requestRaw("POST", resourcePath("/recordings", id, ":export"));
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement("a");
      a.href = url;
      a.download = attachmentName(res.headers.get("Content-Disposition")) ?? `${id}.guac`;
      document.body.append(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
    } catch (e) {
      setExportError(e);
    } finally {
      setExporting(false);
    }
  };

  const doDelete = async () => {
    try {
      await api.del(resourcePath("/recordings", id));
      void qc.invalidateQueries({ queryKey: ["list", "/recordings"] });
      setFlash(t("flash.deleted", { what: t("resource.recording") }));
      navigate("/recordings");
    } catch (e) {
      setError(e);
    }
  };

  return (
    <section data-testid="detail-recordings">
      <p className="breadcrumb">
        <Link href="/recordings">{t("nav.recordings")}</Link>
      </p>
      <PageHeader
        title={recordings.name(r as unknown as Item)}
        actions={
          <>
            {can("exportRecording") ? (
              <Button onClick={() => void doExport()} busy={exporting} data-testid="export">
                {t("recording.export")}
              </Button>
            ) : null}
            {can("deleteRecording") ? (
              <Button variant="danger" onClick={() => setConfirm(true)} data-testid="delete">
                {t("common.delete")}
              </Button>
            ) : null}
          </>
        }
      />
      <Flash />
      {exportError ? <ErrorView error={exportError} testId="export-error" /> : null}
      <dl className="details" data-testid="details">
        <div><dt>{t("field.user")}</dt><dd>{s(r.user.display_name ?? r.user.subject)} {r.user.email ? `(${r.user.email})` : ""}</dd></div>
        <div><dt>{t("field.application")}</dt><dd>{s(r.application.name)} · {t(`enum.protocol.${r.application.protocol}` as MessageKey)}</dd></div>
        <div><dt>{t("field.recordingMode")}</dt><dd>{t(`enum.recordingMode.${r.mode}` as MessageKey)}</dd></div>
        <div><dt>{t("field.state")}</dt><dd><StateBadge value={r.state} label={t(`enum.recordingState.${r.state}` as MessageKey)} /></dd></div>
        <div><dt>{t("field.startedAt")}</dt><dd>{dt(r.started_at)}</dd></div>
        <div><dt>{t("field.endedAt")}</dt><dd>{dt(r.ended_at)} {r.end_reason ? `· ${r.end_reason}` : ""}</dd></div>
        <div><dt>{t("field.size")}</dt><dd>{sizeText(r.size_bytes)} · {t("recording.chunks", { count: r.chunk_count })}</dd></div>
        <div><dt>{t("field.integrity")}</dt><dd data-testid="integrity">{r.integrity.verified === null ? t("recording.integrityUnchecked") : r.integrity.verified ? t("recording.integrityOk") : t("recording.integrityBroken")}</dd></div>
        <div><dt>{t("field.retentionUntil")}</dt><dd>{dt(r.retention_until)}</dd></div>
        <div><dt>{t("field.session")}</dt><dd><Link href={`/sessions/${encodeURIComponent(r.session_id)}`}>{r.session_id}</Link></dd></div>
      </dl>
      <section className="panel" aria-labelledby="player-title">
        <h2 id="player-title">{t("recording.playerTitle")}</h2>
        {r.state === "recording" ? <p className="muted">{t("recording.inProgress")}</p> : <Player recordingId={id} startAt={startAt} />}
      </section>
      <RelatedLinks recording={r} />
      <Dialog
        open={confirm}
        title={t("delete.title", { name: recordings.name(r as unknown as Item) })}
        onClose={() => setConfirm(false)}
        testId="delete-dialog"
        actions={
          <>
            <Button variant="danger" onClick={() => void doDelete()} data-testid="delete-confirm">{t("common.delete")}</Button>
            <Button onClick={() => setConfirm(false)}>{t("common.cancel")}</Button>
          </>
        }
      >
        {error ? <ErrorView error={error} /> : <p>{t("recording.deleteText")}</p>}
      </Dialog>
    </section>
  );
}

/** Links from a recording to its audit trail and to related recordings (issue #49). */
function RelatedLinks({ recording: r }: { recording: Recording }) {
  const { t } = useI18n();
  const { can } = useSession();
  const audit = can("listAuditEvents");
  return (
    <section className="panel" aria-labelledby="related-title" data-testid="recording-related">
      <h2 id="related-title">{t("recording.relatedTitle")}</h2>
      <ul className="link-list">
        {audit ? (
          <>
            <li>
              <Link href={auditDuringRecordingHref(r)} data-testid="audit-during-recording">
                {t("recording.auditDuring")}
              </Link>
            </li>
            <li>
              <Link href={listHref("/audit-events", { session_id: r.session_id })} data-testid="audit-of-session">
                {t("recording.auditOfSession")}
              </Link>
            </li>
            <li>
              <Link href={listHref("/audit-events", { target_id: r.id })} data-testid="audit-of-recording">
                {t("recording.auditOfRecording")}
              </Link>
            </li>
          </>
        ) : null}
        {audit && can("getAuditEvent") && r.integrity.audit_event_id ? (
          <li>
            <Link href={`/audit-events/${encodeURIComponent(r.integrity.audit_event_id)}`} data-testid="audit-integrity-event">
              {t("recording.integrityEvent")}
            </Link>
          </li>
        ) : null}
        {r.session_id ? (
          <li>
            <Link href={listHref("/recordings", { session_id: r.session_id })} data-testid="recordings-of-session">
              {t("recording.ofSession")}
            </Link>
          </li>
        ) : null}
        {r.user?.id ? (
          <li>
            <Link href={listHref("/recordings", { user_id: r.user.id })} data-testid="recordings-of-user">
              {t("recording.ofUser")}
            </Link>
          </li>
        ) : null}
        {r.application?.id ? (
          <li>
            <Link href={listHref("/recordings", { application_id: r.application.id })} data-testid="recordings-of-application">
              {t("recording.ofApplication")}
            </Link>
          </li>
        ) : null}
      </ul>
    </section>
  );
}

/** The file name of an `attachment; filename="..."` header, if it is safe. */
export function attachmentName(header: string | null): string | null {
  const m = header?.match(/filename="([^"/\\]+)"/);
  return m?.[1] ?? null;
}
