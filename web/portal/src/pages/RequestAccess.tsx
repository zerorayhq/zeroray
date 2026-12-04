import { useEffect, useId, useState, type FormEvent } from "react";
import { useMutation } from "@tanstack/react-query";
import {
  characterCount,
  customDurationProblem,
  durationLabel,
  durationPresets,
  justificationProblem,
  maxJustificationLength,
  refusalMessage,
} from "../accessRequests.ts";
import { ApiError, createAccessRequest, type Me, type RequestableApplication } from "../api.ts";
import { Layout } from "../components/Layout.tsx";
import { Spinner } from "../components/Spinner.tsx";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { MessageKey } from "../i18n/i18n.ts";
import { navigate, type Location } from "../router.ts";
import {
  accessRequestsKey,
  csrfToken,
  handleUnauthenticated,
  meKey,
  requestableKey,
  useQueryClient,
  useRequestableApplications,
} from "../queries.ts";
import { kindLabel } from "./Launcher.tsx";
import { PortalLink } from "../components/PortalLink.tsx";

const customChoice = "custom";

/**
 * Request access page (FR-POL-09, ADR-0069 UI flow 2): the applications the
 * user may request, a duration from the presets within the application's
 * maximum or in whole minutes, and a justification with the hint not to
 * enter secrets. Client-side checks follow the IF-6 schema; refusals of the
 * control plane are shown inline.
 */
export function RequestAccess({ me, location }: { me: Me; location: Location }) {
  const { t } = useI18n();
  const client = useQueryClient();
  const apps = useRequestableApplications();
  const ids = {
    app: useId(),
    appError: useId(),
    duration: useId(),
    custom: useId(),
    customHint: useId(),
    customError: useId(),
    justification: useId(),
    justificationHint: useId(),
    secrets: useId(),
    count: useId(),
    justificationError: useId(),
  };

  const [appId, setAppId] = useState(location.query.get("application") ?? "");
  const [choice, setChoice] = useState<string>("");
  const [minutes, setMinutes] = useState("");
  const [justification, setJustification] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [refusal, setRefusal] = useState<MessageKey | null>(null);
  const [focusRequest, setFocusRequest] = useState(0);

  useEffect(() => {
    if (apps.isError) handleUnauthenticated(client, apps.error);
  }, [apps.isError, apps.error, client]);

  const list = apps.data ?? [];
  const app: RequestableApplication | undefined = list.find((a) => a.id === appId);
  const presets = app ? durationPresets(app.max_duration_seconds) : [];
  // The first preset is the default; an application change keeps a preset
  // only when the new maximum allows it.
  const selected = choice === customChoice || presets.includes(Number(choice)) ? choice : String(presets[0] ?? customChoice);

  const show = (seconds: number) => {
    const label = durationLabel(seconds);
    return t(label.key, label.params);
  };
  const maxLabel = app ? show(app.max_duration_seconds) : "";

  const appProblem: MessageKey | null = app ? null : "requestAccess.applicationRequired";
  const durationProblem: MessageKey | null = app && selected === customChoice ? customDurationProblem(minutes, app.max_duration_seconds) : null;
  const textProblem = justificationProblem(justification);
  const durationSeconds = selected === customChoice ? Number(minutes.trim()) * 60 : Number(selected);
  const params = { duration: maxLabel, max: maxJustificationLength };

  // After a refused submit, move focus to the first field with a problem, in
  // form order, so keyboard and screen reader users land on what needs
  // fixing; by then the field carries aria-invalid and its error text.
  const firstInvalid = appProblem ? ids.app : durationProblem ? ids.custom : textProblem ? ids.justification : null;
  useEffect(() => {
    if (focusRequest > 0 && firstInvalid) document.getElementById(firstInvalid)?.focus();
    // Only a new submit moves focus, not later edits, so firstInvalid is
    // deliberately not a dependency.
  }, [focusRequest]);

  const create = useMutation({
    mutationFn: async (input: { applicationId: string; durationSeconds: number; justification: string }) => {
      try {
        return await createAccessRequest(csrfToken(client) ?? me.csrf_token, input);
      } catch (err) {
        if (!(err instanceof ApiError) || err.code !== "csrf_token_invalid") throw err;
        // The session's CSRF token changed; load the current one once.
        await client.refetchQueries({ queryKey: meKey });
        return createAccessRequest(csrfToken(client) ?? me.csrf_token, input);
      }
    },
    onSuccess: (created) => {
      void client.invalidateQueries({ queryKey: requestableKey });
      void client.invalidateQueries({ queryKey: accessRequestsKey });
      navigate(`/requests?created=${encodeURIComponent(created.id)}`);
    },
    onError: (err) => {
      if (handleUnauthenticated(client, err)) return;
      const code = err instanceof ApiError ? err.code : undefined;
      setRefusal(refusalMessage(code));
      // The list changed under the user (not requestable, pending, active,
      // allowed): load it again.
      if (code && code !== "validation_failed" && code !== "duration_out_of_range" && code !== "rate_limited") {
        void client.invalidateQueries({ queryKey: requestableKey });
      }
    },
  });

  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    setSubmitted(true);
    setRefusal(null);
    if (!app || appProblem || durationProblem || textProblem) {
      // Focus moves after the render that sets aria-invalid and the error
      // references (effect below).
      setFocusRequest((n) => n + 1);
      return;
    }
    create.mutate({ applicationId: app.id, durationSeconds, justification });
  };

  const describedBy = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(" ") || undefined;
  const showErrors = submitted;

  let content;
  if (apps.isPending) {
    content = <Spinner />;
  } else if (apps.isError) {
    content = (
      <div className="notice">
        <p className="inline-error" role="alert">
          {t("requestAccess.loadFailed")}
        </p>
        <button type="button" className="button button-secondary" onClick={() => void apps.refetch()}>
          {t("common.retry")}
        </button>
      </div>
    );
  } else if (list.length === 0) {
    content = (
      <p className="muted empty" data-testid="requestable-empty">
        {t("requestAccess.empty")}
      </p>
    );
  } else {
    content = (
      <form className="card form" noValidate onSubmit={onSubmit} data-testid="request-form">
        <div className="stack">
          <label className="field-label" htmlFor={ids.app}>
            {t("requestAccess.application")}
          </label>
          <select
            id={ids.app}
            className="input"
            value={app ? app.id : ""}
            onChange={(event) => {
              setAppId(event.target.value);
              setRefusal(null);
            }}
            aria-invalid={showErrors && appProblem ? true : undefined}
            aria-describedby={describedBy(showErrors && appProblem && ids.appError)}
            data-testid="request-application"
          >
            <option value="" disabled>
              {t("requestAccess.applicationPlaceholder")}
            </option>
            {list.map((a) => (
              <option key={a.id} value={a.id}>
                {`${a.name} (${t(kindLabel(a))})`}
              </option>
            ))}
          </select>
          {showErrors && appProblem && (
            <p className="field-error" id={ids.appError}>
              {t(appProblem)}
            </p>
          )}
          {app?.description && <p className="field-hint">{app.description}</p>}
        </div>

        {app && (
          <fieldset className="stack fieldset" aria-describedby={ids.duration}>
            <legend className="field-label">{t("requestAccess.duration")}</legend>
            <p className="field-hint" id={ids.duration} data-testid="request-max">
              {t("requestAccess.maxDuration", { duration: maxLabel })}
            </p>
            <div className="choice-row">
              {presets.map((seconds) => (
                <label key={seconds} className="choice">
                  <input
                    type="radio"
                    name="duration"
                    value={String(seconds)}
                    checked={selected === String(seconds)}
                    onChange={() => setChoice(String(seconds))}
                    data-testid="request-preset"
                  />
                  <span>{show(seconds)}</span>
                </label>
              ))}
              <label className="choice">
                <input
                  type="radio"
                  name="duration"
                  value={customChoice}
                  checked={selected === customChoice}
                  onChange={() => setChoice(customChoice)}
                  data-testid="request-custom"
                />
                <span>{t("requestAccess.duration.custom")}</span>
              </label>
            </div>
            {selected === customChoice && (
              <div className="stack">
                <label className="field-label" htmlFor={ids.custom}>
                  {t("requestAccess.duration.customLabel")}
                </label>
                <input
                  id={ids.custom}
                  className="input input-short"
                  type="text"
                  inputMode="numeric"
                  autoComplete="off"
                  value={minutes}
                  onChange={(event) => setMinutes(event.target.value)}
                  aria-invalid={showErrors && durationProblem ? true : undefined}
                  aria-describedby={describedBy(ids.customHint, showErrors && durationProblem && ids.customError)}
                  data-testid="request-minutes"
                />
                <p className="field-hint" id={ids.customHint}>
                  {t("requestAccess.duration.customHint", { duration: maxLabel })}
                </p>
                {showErrors && durationProblem && (
                  <p className="field-error" id={ids.customError} data-testid="request-duration-error">
                    {t(durationProblem, params)}
                  </p>
                )}
              </div>
            )}
          </fieldset>
        )}

        <div className="stack">
          <label className="field-label" htmlFor={ids.justification}>
            {t("requestAccess.justification")}
          </label>
          <p className="field-hint" id={ids.justificationHint}>
            {t("requestAccess.justification.hint")}
          </p>
          <p className="secret-hint" id={ids.secrets} data-testid="request-secrets-hint">
            {t("requestAccess.justification.secrets")}
          </p>
          <textarea
            id={ids.justification}
            className="input textarea"
            rows={4}
            value={justification}
            onChange={(event) => setJustification(event.target.value)}
            aria-invalid={showErrors && textProblem ? true : undefined}
            aria-describedby={describedBy(ids.justificationHint, ids.secrets, ids.count, showErrors && textProblem && ids.justificationError)}
            data-testid="request-justification"
          />
          <p className="field-hint counter" id={ids.count}>
            {t("requestAccess.justification.count", { count: characterCount(justification), max: maxJustificationLength })}
          </p>
          {showErrors && textProblem && (
            <p className="field-error" id={ids.justificationError} data-testid="request-justification-error">
              {t(textProblem, params)}
            </p>
          )}
        </div>

        {refusal && (
          <p className="inline-error" role="alert" data-testid="request-refusal">
            {t(refusal)}
          </p>
        )}
        <div className="actions">
          <PortalLink className="button button-secondary" to="/">
            {t("common.cancel")}
          </PortalLink>
          <button type="submit" className="button button-primary" disabled={create.isPending} data-testid="request-submit">
            {create.isPending ? t("requestAccess.submitting") : t("requestAccess.submit")}
          </button>
        </div>
      </form>
    );
  }

  return (
    <Layout me={me}>
      <div className="page-narrow">
        <div className="launcher-head">
          <h1>{t("requestAccess.title")}</h1>
          <PortalLink className="button button-secondary button-small" to="/requests">
            {t("launcher.myRequests")}
          </PortalLink>
        </div>
        <p className="muted intro">{t("requestAccess.intro")}</p>
        {content}
      </div>
    </Layout>
  );
}
