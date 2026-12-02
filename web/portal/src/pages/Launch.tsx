import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, launchApplication, type Me, type PortalApplication } from "../api.ts";
import { Card, Layout } from "../components/Layout.tsx";
import { Spinner } from "../components/Spinner.tsx";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { navigate } from "../router.ts";
import { rememberRemote } from "../remoteSessions.ts";
import { recordLaunch, type ActivityKind } from "../activity.ts";
import { applicationsKey, csrfToken, handleUnauthenticated, meKey, useApplications, useQueryClient } from "../queries.ts";
import { ErrorCard } from "./ErrorPage.tsx";

/** How long the waiting page retries a pending decision before giving up. */
const pendingLimitMs = 5 * 60 * 1000;
const defaultRetrySeconds = 2;

type Phase =
  | { kind: "idle" }
  | { kind: "launching" }
  | { kind: "pending" }
  | { kind: "error"; code: string | undefined; requestId: string | undefined };

export function deniedPath(applicationId: string, reason: string, requestId?: string): string {
  const query = new URLSearchParams({ application: applicationId, reason });
  if (requestId) query.set("request_id", requestId);
  return `/denied?${query.toString()}`;
}

/**
 * Launch flow of one application (flow A steps 5 to 7, IF-6
 * launchApplication): the recording notice for recorded applications
 * (FR-REC-02), the waiting page while a webhook decision is pending
 * (section 7.4), and the denied page.
 */
export function Launch({ me, id }: { me: Me; id: string }) {
  const { t, language } = useI18n();
  const apps = useApplications();
  const client = useQueryClient();
  const app: PortalApplication | undefined = apps.data?.find((a) => a.id === id);

  const [acknowledged, setAcknowledged] = useState(false);
  const [noticeRequired, setNoticeRequired] = useState(false);
  const [phase, setPhase] = useState<Phase>({ kind: "idle" });
  const started = useRef(false);
  const alive = useRef(true);
  const timer = useRef<number | undefined>(undefined);
  const pendingSince = useRef<number | undefined>(undefined);
  const csrfRetried = useRef(false);

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      window.clearTimeout(timer.current);
    };
  }, []);

  const attempt = useCallback(
    async (target: PortalApplication, ack: boolean): Promise<void> => {
      if (!alive.current) return;
      setPhase((p) => (p.kind === "pending" ? p : { kind: "launching" }));
      try {
        const result = await launchApplication(target.id, csrfToken(client) ?? me.csrf_token, ack);
        if (!alive.current) return;
        const kind: ActivityKind = target.kind === "remote" && target.protocol ? target.protocol : "http";
        if ((result.kind === "http" && result.url) || (result.kind === "remote" && result.remote)) {
          recordLaunch(me.session.id, { applicationId: target.id, name: target.name, kind });
        }
        if (result.kind === "http" && result.url) {
          window.location.assign(result.url);
          return;
        }
        if (result.kind === "remote" && result.remote) {
          rememberRemote({ applicationId: target.id, name: target.name, remote: result.remote, expiresAt: result.expires_at });
          navigate(`/session/${encodeURIComponent(target.id)}`, { replace: true });
          return;
        }
        setPhase({ kind: "error", code: undefined, requestId: undefined });
      } catch (err) {
        if (!alive.current) return;
        if (!(err instanceof ApiError)) {
          setPhase({ kind: "error", code: undefined, requestId: undefined });
          return;
        }
        if (handleUnauthenticated(client, err)) return;
        if (err.status === 403 && err.reason === "pending") {
          const since = pendingSince.current ?? Date.now();
          pendingSince.current = since;
          if (Date.now() - since > pendingLimitMs) {
            navigate(deniedPath(target.id, "pending", err.requestId), { replace: true });
            return;
          }
          setPhase({ kind: "pending" });
          const wait = (err.retryAfterSeconds ?? defaultRetrySeconds) * 1000;
          timer.current = window.setTimeout(() => void attempt(target, ack), wait);
          return;
        }
        if (err.status === 403 && err.reason) {
          navigate(deniedPath(target.id, err.reason, err.requestId), { replace: true });
          return;
        }
        if (err.status === 403 && err.code === "csrf_token_invalid" && !csrfRetried.current) {
          // The session's CSRF token changed (for example after a refresh);
          // load the current one and try once more.
          csrfRetried.current = true;
          await client.refetchQueries({ queryKey: meKey });
          void attempt(target, ack);
          return;
        }
        if (err.status === 422 && err.code === "recording_notice_required") {
          // The recording setting changed since the list was loaded; reload
          // it so the notice text is shown (FR-REC-02).
          void client.invalidateQueries({ queryKey: applicationsKey });
          setNoticeRequired(true);
          setAcknowledged(false);
          started.current = false;
          setPhase({ kind: "idle" });
          return;
        }
        setPhase({ kind: "error", code: err.status === 404 ? "not_found" : err.code, requestId: err.requestId });
      }
    },
    [client, me.csrf_token, me.session.id],
  );

  useEffect(() => {
    if (apps.isError) handleUnauthenticated(client, apps.error);
  }, [apps.isError, apps.error, client]);

  const needsNotice = !!app && (app.recording !== null || noticeRequired) && !acknowledged;

  useEffect(() => {
    if (!app || needsNotice || started.current) return;
    started.current = true;
    void attempt(app, acknowledged);
  }, [app, needsNotice, acknowledged, attempt]);

  const cancel = () => navigate("/");

  let content;
  if (apps.isPending) {
    content = <Spinner />;
  } else if (apps.isError || !app) {
    content = <ErrorCard code={apps.isError ? (apps.error instanceof ApiError ? apps.error.code : undefined) : "not_found"} />;
  } else if (phase.kind === "error") {
    content = <ErrorCard code={phase.code} requestId={phase.requestId} />;
  } else if (needsNotice) {
    // The administrator writes the notice in English and German only (IF-6
    // settings); other UI languages show the English text (ADR-0057).
    const notice = app.recording ? (language === "de" ? app.recording.notice.de : app.recording.notice.en) : undefined;
    content = (
      <Card testId="recording-notice">
        <h1>
          <span className="rec-dot rec-dot-large" aria-hidden="true" />
          {t("launch.notice.title")}
        </h1>
        <p>{t("launch.notice.intro", { name: app.name })}</p>
        {notice && (
          <blockquote className="notice-text" data-testid="recording-notice-text">
            {notice}
          </blockquote>
        )}
        <div className="actions">
          <button type="button" className="button button-secondary" onClick={cancel}>
            {t("common.cancel")}
          </button>
          <button
            type="button"
            className="button button-primary"
            onClick={() => setAcknowledged(true)}
            data-testid="recording-accept"
          >
            {t("launch.notice.accept")}
          </button>
        </div>
      </Card>
    );
  } else if (phase.kind === "pending") {
    content = (
      <Card testId="pending">
        <h1>{t("pending.title")}</h1>
        <p>{t("pending.body", { name: app.name })}</p>
        <Spinner />
        <div className="actions">
          <button type="button" className="button button-secondary" onClick={cancel}>
            {t("common.cancel")}
          </button>
        </div>
      </Card>
    );
  } else {
    content = (
      <Card testId="launching">
        <Spinner label={t("launch.opening", { name: app.name })} />
      </Card>
    );
  }

  return (
    <Layout me={me} narrow>
      {content}
    </Layout>
  );
}
