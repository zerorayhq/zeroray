import { useEffect, useId, useMemo, useState } from "react";
import type { Me, PortalApplication } from "../api.ts";
import { Layout } from "../components/Layout.tsx";
import { PortalLink } from "../components/PortalLink.tsx";
import { Spinner } from "../components/Spinner.tsx";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { MessageKey } from "../i18n/i18n.ts";
import { navigate } from "../router.ts";
import { handleUnauthenticated, useApplications, useQueryClient } from "../queries.ts";

export function kindLabel(app: Pick<PortalApplication, "kind" | "protocol">): MessageKey {
  if (app.kind === "http") return "launcher.kind.http";
  switch (app.protocol) {
    case "rdp":
      return "launcher.kind.rdp";
    case "vnc":
      return "launcher.kind.vnc";
    case "telnet":
      return "launcher.kind.telnet";
    default:
      return "launcher.kind.ssh";
  }
}

function matches(app: PortalApplication, query: string): boolean {
  const q = query.trim().toLocaleLowerCase();
  return q === "" || app.name.toLocaleLowerCase().includes(q) || (app.description ?? "").toLocaleLowerCase().includes(q);
}

/**
 * Application launcher: only the applications the control plane allows for
 * this session right now (FR-ACC-04), with search (section 5.7).
 */
export function Launcher({ me }: { me: Me }) {
  const { t, language } = useI18n();
  const apps = useApplications();
  const client = useQueryClient();
  const [query, setQuery] = useState("");
  const searchId = useId();

  useEffect(() => {
    if (apps.isError) handleUnauthenticated(client, apps.error);
  }, [apps.isError, apps.error, client]);

  const sorted = useMemo(
    () => [...(apps.data ?? [])].sort((a, b) => a.name.localeCompare(b.name)),
    [apps.data],
  );
  const visible = sorted.filter((app) => matches(app, query));
  const time = new Intl.DateTimeFormat(language, { dateStyle: "medium", timeStyle: "short" });

  let content;
  if (apps.isPending) {
    content = <Spinner />;
  } else if (apps.isError) {
    content = (
      <div className="notice">
        <p className="inline-error" role="alert">
          {t("launcher.loadFailed")}
        </p>
        <button type="button" className="button button-secondary" onClick={() => void apps.refetch()}>
          {t("common.retry")}
        </button>
      </div>
    );
  } else if (sorted.length === 0) {
    content = (
      <p className="muted empty" data-testid="launcher-empty">
        {t("launcher.empty")}
      </p>
    );
  } else if (visible.length === 0) {
    content = <p className="muted empty">{t("launcher.noMatch", { query: query.trim() })}</p>;
  } else {
    content = (
      <ul className="app-grid" data-testid="app-list">
        {visible.map((app) => (
          <li key={app.id}>
            <a
              className="app-card"
              href={`/launch/${encodeURIComponent(app.id)}`}
              data-testid="app"
              data-app-id={app.id}
              onClick={(event) => {
                if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
                event.preventDefault();
                navigate(`/launch/${encodeURIComponent(app.id)}`);
              }}
            >
              {/* The accessible name starts with "Open <name>" and contains the
                  visible text, so it matches what sighted users see (WCAG 2.5.3). */}
              <span className="visually-hidden">{t("launcher.open", { name: app.name })}</span>
              <span className={`app-icon app-icon-${app.kind}`} aria-hidden="true">
                {app.name.trim().charAt(0).toUpperCase()}
              </span>
              <span className="app-text">
                <span className="app-name">{app.name}</span>
                {app.description && <span className="app-description">{app.description}</span>}
                <span className="app-meta">
                  <span className="tag">{t(kindLabel(app))}</span>
                  {app.temporary_access_until && (
                    // Access from an approved request ends at this time (FR-POL-08, ADR-0069).
                    // It is part of the link's accessible name like the other tags, so it
                    // is not also referenced as a description (read once, #142).
                    <span className="tag tag-temporary" data-testid="temporary-tag">
                      {t("launcher.temporaryUntil", { time: time.format(new Date(app.temporary_access_until)) })}
                    </span>
                  )}
                  {app.recording && (
                    <span className="tag tag-recording" data-testid="recorded-tag">
                      <span className="rec-dot" aria-hidden="true" />
                      {t("launcher.recorded")}
                    </span>
                  )}
                </span>
              </span>
            </a>
          </li>
        ))}
      </ul>
    );
  }

  return (
    <Layout me={me}>
      <div className="launcher-head">
        <h1>{t("launcher.title")}</h1>
        <nav className="request-nav" aria-label={t("launcher.requestsNav")}>
          <PortalLink className="button button-secondary button-small" to="/requests/new" testId="nav-request-access">
            {t("launcher.requestAccess")}
          </PortalLink>
          <PortalLink className="button button-secondary button-small" to="/requests" testId="nav-my-requests">
            {t("launcher.myRequests")}
          </PortalLink>
        </nav>
        {sorted.length > 0 && (
          <div className="search">
            <label htmlFor={searchId} className="visually-hidden">
              {t("launcher.searchLabel")}
            </label>
            <input
              id={searchId}
              className="input"
              type="search"
              placeholder={t("launcher.searchPlaceholder")}
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              data-testid="search"
            />
          </div>
        )}
      </div>
      {content}
    </Layout>
  );
}
