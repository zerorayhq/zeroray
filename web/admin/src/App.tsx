// Routing of the admin UI. Without a session every path shows the login;
// with one, each route renders inside the shell with its help page.
import { useEffect, type ReactNode } from "react";
import { Spinner, match, navigate, useLocation } from "@zeroray/ui-kit";
import { useI18n } from "./i18n/I18nProvider.tsx";
import { SessionProvider, useMeQuery } from "./session.tsx";
import { Shell } from "./components/Shell.tsx";
import { ErrorView } from "./components/ErrorView.tsx";
import type { HelpKey } from "./help.ts";
import { crudResources, policies } from "./resources/defs.tsx";
import { ResourceCreatePage, ResourceDetailPage, ResourceListPage } from "./pages/ResourcePages.tsx";
import { Login } from "./pages/Login.tsx";
import { NotFound } from "./pages/NotFound.tsx";
import { Dashboard } from "./pages/Dashboard.tsx";
import { PolicyPage } from "./pages/PolicyPage.tsx";
import { AuditLog, AuditEventPage } from "./pages/AuditLog.tsx";
import { RecordingsPage, RecordingPage } from "./pages/Recordings.tsx";
import { SettingsPage } from "./pages/Settings.tsx";
import { AccessRequestPage, AccessRequestsPage, TemporaryGrantPage, TemporaryGrantsPage } from "./access/pages.tsx";
import { homePath } from "./auth.ts";
import "./pages/applicationExtras.tsx";
import "./pages/sessionExtras.tsx";

/** Replaces the current history entry with another path of the app. */
function Redirect({ to }: { to: string }) {
  useEffect(() => navigate(to, { replace: true }), [to]);
  return null;
}

interface Route {
  help: HelpKey;
  page: ReactNode;
}

function route(path: string, home: string): Route | null {
  let p: Record<string, string> | null;
  if (path === "/" || path === "") {
    // An Access Approver may not open the dashboard; their home is the
    // queue. The URL changes to it, so its navigation entry is current.
    if (home !== "/") return { help: "access-requests", page: <Redirect to={home} /> };
    return { help: "dashboard", page: <Dashboard /> };
  }
  if (match("/access-requests", path)) return { help: "access-requests", page: <AccessRequestsPage /> };
  if ((p = match("/access-requests/:id", path))) return { help: "access-requests", page: <AccessRequestPage id={p.id ?? ""} key={p.id} /> };
  if (match("/temporary-grants", path)) return { help: "temporary-grants", page: <TemporaryGrantsPage /> };
  if ((p = match("/temporary-grants/:id", path))) return { help: "temporary-grants", page: <TemporaryGrantPage id={p.id ?? ""} key={p.id} /> };
  if (match("/policies", path)) return { help: "policies", page: <ResourceListPage def={policies} /> };
  if (match("/policies/new", path)) return { help: "policies", page: <PolicyPage /> };
  if ((p = match("/policies/:id", path))) return { help: "policies", page: <PolicyPage id={p.id ?? ""} key={p.id} /> };
  if (match("/audit-events", path)) return { help: "audit-events", page: <AuditLog /> };
  if ((p = match("/audit-events/:id", path))) return { help: "audit-events", page: <AuditEventPage id={p.id ?? ""} key={p.id} /> };
  if (match("/recordings", path)) return { help: "recordings", page: <RecordingsPage /> };
  if ((p = match("/recordings/:id", path))) return { help: "recordings", page: <RecordingPage id={p.id ?? ""} key={p.id} /> };
  if (match("/settings", path)) return { help: "settings", page: <SettingsPage /> };
  if ((p = match("/:key", path))) {
    const def = crudResources[p.key ?? ""];
    if (def) return { help: def.help, page: <ResourceListPage def={def} key={def.key} /> };
  }
  if ((p = match("/:key/new", path))) {
    const def = crudResources[p.key ?? ""];
    if (def) return { help: def.help, page: <ResourceCreatePage def={def} key={def.key} /> };
  }
  if ((p = match("/:key/:id", path))) {
    const def = crudResources[p.key ?? ""];
    if (def) return { help: def.help, page: <ResourceDetailPage def={def} id={p.id ?? ""} key={`${def.key}/${p.id}`} /> };
  }
  return null;
}

export function App() {
  const { t } = useI18n();
  const me = useMeQuery();
  const { path } = useLocation();
  if (me.isPending) return <Spinner label={t("common.loading")} />;
  if (me.error) return <ErrorView error={me.error} />;
  if (!me.data) return <Login />;
  const r = route(path, homePath(me.data.roles));
  return (
    <SessionProvider principal={me.data}>
      <Shell help={r?.help ?? "dashboard"}>{r ? r.page : <NotFound />}</Shell>
    </SessionProvider>
  );
}
