import { useEffect, useId, useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { ApiError, logout, type Me } from "../api.ts";
import { suppressAutoLogin } from "../autoLogin.ts";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { navigate } from "../router.ts";
import { activities, clearActivity, isLive, useActivityVersion } from "../activity.ts";
import { accessRequestsKey, applicationsKey, csrfToken, handleUnauthenticated, meKey, requestableKey, useQueryClient } from "../queries.ts";

function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  const first = parts[0]?.[0] ?? "";
  const last = parts.length > 1 ? (parts[parts.length - 1]?.[0] ?? "") : "";
  return (first + last).toUpperCase() || "?";
}

/**
 * Session panel: who is signed in, session times, the applications opened in
 * this session (open remote sessions marked live) and logout (FR-IDN-06).
 */
export function SessionPanel({ me }: { me: Me }) {
  const { t, language } = useI18n();
  const [open, setOpen] = useState(false);
  const panelId = useId();
  const root = useRef<HTMLDivElement>(null);
  const client = useQueryClient();
  useActivityVersion();

  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    const onClick = (event: MouseEvent) => {
      if (root.current && !root.current.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onClick);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onClick);
    };
  }, [open]);

  const signOut = useMutation({
    mutationFn: async () => {
      // Queries failing with 401 once the session ends show the login page;
      // it must not sign in again before the end-session redirect (FR-IDN-06).
      suppressAutoLogin();
      try {
        return await logout(csrfToken(client) ?? me.csrf_token);
      } catch (err) {
        if (!(err instanceof ApiError) || err.code !== "csrf_token_invalid") throw err;
        // The session's CSRF token changed; load the current one once.
        await client.refetchQueries({ queryKey: meKey });
        return logout(csrfToken(client) ?? me.csrf_token);
      }
    },
    onSuccess: (redirectURL) => {
      clearActivity();
      client.removeQueries({ queryKey: applicationsKey });
      client.removeQueries({ queryKey: requestableKey });
      client.removeQueries({ queryKey: accessRequestsKey });
      if (redirectURL) {
        // Continue to the identity provider's end-session endpoint.
        window.location.assign(redirectURL);
        return;
      }
      client.setQueryData(meKey, null);
      navigate("/logged-out", { replace: true });
    },
    onError: (err) => {
      if (handleUnauthenticated(client, err)) navigate("/logged-out", { replace: true });
    },
  });

  const time = new Intl.DateTimeFormat(language, { dateStyle: "medium", timeStyle: "short" });
  const show = (value: string) => time.format(new Date(value));
  const clock = new Intl.DateTimeFormat(language, { timeStyle: "short" });
  const used = open ? activities(me.session.id) : [];

  return (
    <div className="session" ref={root}>
      <button
        type="button"
        className="session-button"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((v) => !v)}
        data-testid="session-button"
      >
        <span className="avatar" aria-hidden="true">
          {initials(me.user.display_name)}
        </span>
        <span className="session-name">{me.user.display_name}</span>
        {/* Visible name first, then the purpose (WCAG 2.5.3). */}
        <span className="visually-hidden">{t("session.menu")}</span>
      </button>
      {open && (
        <div className="session-panel" id={panelId} data-testid="session-panel">
          <p className="session-label">{t("session.signedInAs")}</p>
          <p className="session-user">{me.user.display_name}</p>
          {me.user.email && <p className="session-email">{me.user.email}</p>}
          <dl className="session-times">
            <dt>{t("session.since")}</dt>
            <dd>{show(me.session.created_at)}</dd>
            <dt>{t("session.idleExpires")}</dt>
            <dd>{show(me.session.idle_expires_at)}</dd>
            <dt>{t("session.expires")}</dt>
            <dd>{show(me.session.expires_at)}</dd>
          </dl>
          <p className="session-label">{t("session.applications")}</p>
          {used.length === 0 ? (
            <p className="session-apps-empty muted" data-testid="session-apps-empty">
              {t("session.applicationsNone")}
            </p>
          ) : (
            <ul className="session-apps" data-testid="session-apps">
              {used.map((a) => (
                <li key={a.applicationId} data-testid="session-app" data-live={isLive(a.applicationId) ? "true" : "false"}>
                  <span className="session-app-name">{a.name}</span>
                  <span className="session-app-meta">
                    {isLive(a.applicationId)
                      ? t("session.applicationLive")
                      : t("session.applicationOpened", { time: clock.format(new Date(a.openedAt)) })}
                  </span>
                </li>
              ))}
            </ul>
          )}
          {signOut.isError && !signOut.isPending && (
            <p className="inline-error" role="alert">
              {t("session.logoutFailed")}
            </p>
          )}
          <button
            type="button"
            className="button button-secondary button-block"
            onClick={() => signOut.mutate()}
            disabled={signOut.isPending}
            data-testid="logout"
          >
            {signOut.isPending ? t("session.loggingOut") : t("session.logout")}
          </button>
        </div>
      )}
    </div>
  );
}
