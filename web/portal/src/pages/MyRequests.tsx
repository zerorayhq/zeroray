import { useEffect, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { cancelAccessRequest, ApiError, type AccessRequest, type Me } from "../api.ts";
import { cancelRefusalMessage, durationLabel, grantKey, statusKey } from "../accessRequests.ts";
import { Layout } from "../components/Layout.tsx";
import { PortalLink } from "../components/PortalLink.tsx";
import { Spinner } from "../components/Spinner.tsx";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { MessageKey } from "../i18n/i18n.ts";
import type { Location } from "../router.ts";
import {
  accessRequestsKey,
  applicationsKey,
  csrfToken,
  handleUnauthenticated,
  meKey,
  requestableKey,
  useAccessRequests,
  useQueryClient,
} from "../queries.ts";

/**
 * My requests (FR-POL-09, ADR-0069 UI flow 3): the user's access requests
 * with status, decision deadline, the approver's comment and, for approved
 * requests, the access window; pending requests can be cancelled.
 */
export function MyRequests({ me, location }: { me: Me; location: Location }) {
  const { t, language } = useI18n();
  const client = useQueryClient();
  const requests = useAccessRequests();
  const created = location.query.get("created");
  const [message, setMessage] = useState<{ key: MessageKey; error: boolean } | null>(
    created ? { key: "requests.created", error: false } : null,
  );

  useEffect(() => {
    if (requests.isError) handleUnauthenticated(client, requests.error);
  }, [requests.isError, requests.error, client]);

  const cancel = useMutation({
    mutationFn: async (id: string) => {
      try {
        return await cancelAccessRequest(id, csrfToken(client) ?? me.csrf_token);
      } catch (err) {
        if (!(err instanceof ApiError) || err.code !== "csrf_token_invalid") throw err;
        await client.refetchQueries({ queryKey: meKey });
        return cancelAccessRequest(id, csrfToken(client) ?? me.csrf_token);
      }
    },
    onSuccess: () => setMessage({ key: "requests.cancelled", error: false }),
    onError: (err) => {
      if (handleUnauthenticated(client, err)) return;
      const e = err instanceof ApiError ? err : undefined;
      setMessage({ key: cancelRefusalMessage(e?.code, e?.status ?? 0), error: true });
    },
    onSettled: () => {
      void client.invalidateQueries({ queryKey: accessRequestsKey });
      void client.invalidateQueries({ queryKey: requestableKey });
      void client.invalidateQueries({ queryKey: applicationsKey });
    },
  });

  const time = new Intl.DateTimeFormat(language, { dateStyle: "medium", timeStyle: "short" });
  const show = (value: string) => time.format(new Date(value));
  const duration = (seconds: number) => {
    const label = durationLabel(seconds);
    return t(label.key, label.params);
  };

  const card = (r: AccessRequest) => (
    <li key={r.id} className="request-card" data-testid="access-request" data-request-id={r.id} data-status={r.status}>
      <div className="request-head">
        <h2 className="request-app">{r.application_name}</h2>
        <span className={`tag tag-status tag-status-${r.status}`} data-testid="request-status">
          {t(statusKey(r.status))}
        </span>
      </div>
      <dl className="request-fields">
        <dt>{t("requests.field.duration")}</dt>
        <dd>{duration(r.duration_seconds)}</dd>
        <dt>{t("requests.field.created")}</dt>
        <dd>{show(r.created_at)}</dd>
        {r.status === "pending" && (
          <>
            <dt>{t("requests.field.deadline")}</dt>
            <dd data-testid="request-deadline">{show(r.decision_deadline)}</dd>
          </>
        )}
        {r.decided_at && (r.status === "approved" || r.status === "rejected") && (
          <>
            <dt>{t("requests.field.decided")}</dt>
            <dd>{show(r.decided_at)}</dd>
          </>
        )}
        {r.grant && (
          <>
            <dt>{t("requests.field.access")}</dt>
            <dd data-testid="request-grant" data-grant-status={r.grant.status}>
              <span className="request-window">{t("requests.window", { from: show(r.grant.not_before), until: show(r.grant.not_after) })}</span>
              <span className={`request-grant request-grant-${r.grant.status}`}>{t(grantKey(r.grant.status), { until: show(r.grant.not_after) })}</span>
            </dd>
          </>
        )}
        {r.decision_comment && (
          <>
            <dt>{t("requests.field.comment")}</dt>
            <dd className="request-text" data-testid="request-comment">
              {r.decision_comment}
            </dd>
          </>
        )}
        <dt>{t("requests.field.justification")}</dt>
        <dd className="request-text">{r.justification}</dd>
      </dl>
      {r.status === "pending" && (
        <div className="actions">
          <button
            type="button"
            className="button button-secondary button-small"
            disabled={cancel.isPending}
            onClick={() => {
              setMessage(null);
              cancel.mutate(r.id);
            }}
            data-testid="request-cancel"
          >
            {cancel.isPending && cancel.variables === r.id ? t("requests.cancelling") : t("requests.cancel")}
          </button>
        </div>
      )}
    </li>
  );

  let content;
  if (requests.isPending) {
    content = <Spinner />;
  } else if (requests.isError) {
    content = (
      <div className="notice">
        <p className="inline-error" role="alert">
          {t("requests.loadFailed")}
        </p>
        <button type="button" className="button button-secondary" onClick={() => void requests.refetch()}>
          {t("common.retry")}
        </button>
      </div>
    );
  } else if (requests.data.length === 0) {
    content = (
      <p className="muted empty" data-testid="requests-empty">
        {t("requests.empty")}
      </p>
    );
  } else {
    content = (
      <ul className="request-list" data-testid="request-list">
        {requests.data.map(card)}
      </ul>
    );
  }

  return (
    <Layout me={me}>
      <div className="page-narrow">
        <div className="launcher-head">
          <h1>{t("requests.title")}</h1>
          <PortalLink className="button button-primary button-small" to="/requests/new">
            {t("requests.new")}
          </PortalLink>
        </div>
        <p className="muted intro">{t("requests.intro")}</p>
        {/* Live region present from the start, so screen readers announce the messages. */}
        <div role="status" aria-live="polite" className="status-region">
          {message && !message.error && (
            <p className="success-message" data-testid="requests-message">
              {t(message.key)}
            </p>
          )}
        </div>
        {message?.error && (
          <p className="inline-error" role="alert" data-testid="requests-error">
            {t(message.key)}
          </p>
        )}
        {content}
      </div>
    </Layout>
  );
}
