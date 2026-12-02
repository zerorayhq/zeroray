// Dashboard (FR-ADM-04, views): component health, active sessions,
// ray state, recent denials and open issues, refreshed every 30 s.
import { useQuery } from "@tanstack/react-query";
import { Button, DataTable, Spinner, api } from "@zeroray/ui-kit";
import type { admin } from "@zeroray/api";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { MessageKey } from "../i18n/catalog.ts";
import { useSession } from "../session.tsx";
import { refs } from "../resources/defs.tsx";
import { StateBadge } from "../resources/display.tsx";
import { PageHeader } from "../components/PageHeader.tsx";
import { PermissionPage } from "../components/PermissionPage.tsx";
import { ErrorView } from "../components/ErrorView.tsx";
import { Link } from "../components/Link.tsx";
import { RefLabel } from "../components/refs.tsx";

type DashboardData = admin.components["schemas"]["Dashboard"];
type Component = DashboardData["components"][number];
type Denial = DashboardData["recent_denials"][number];

function Stat({ label, value, href, testId }: { label: string; value: number | string; href?: string | undefined; testId: string }) {
  const body = (
    <>
      <span className="stat-value">{value}</span>
      <span className="stat-label">{label}</span>
    </>
  );
  return (
    <div className="stat" data-testid={testId}>
      {href ? <Link href={href}>{body}</Link> : body}
    </div>
  );
}

export function Dashboard() {
  const { t, dt } = useI18n();
  const { can } = useSession();
  const q = useQuery({
    queryKey: ["dashboard"],
    enabled: can("getDashboard"),
    refetchInterval: 30_000,
    queryFn: async () => (await api.get<DashboardData>("/dashboard")).data,
  });
  if (!can("getDashboard")) return <PermissionPage />;
  return (
    <section data-testid="dashboard">
      <PageHeader
        title={t("nav.dashboard")}
        actions={
          <Button onClick={() => void q.refetch()} busy={q.isFetching} data-testid="refresh">
            {t("dashboard.refresh")}
          </Button>
        }
      >
        {q.data ? <p className="muted">{t("dashboard.generated", { time: dt(q.data.generated_at), revision: q.data.config_revision })}</p> : null}
      </PageHeader>
      {q.error ? <ErrorView error={q.error} /> : null}
      {q.isPending ? <Spinner label={t("common.loading")} /> : null}
      {q.data ? (
        <>
          <div className="stats">
            <Stat label={t("dashboard.activeSessions")} value={q.data.sessions.active} href={can("listSessions") ? "/sessions" : undefined} testId="stat-sessions" />
            <Stat label={t("dashboard.remoteSessions")} value={q.data.sessions.active_remote} testId="stat-remote" />
            <Stat label={t("dashboard.recordingSessions")} value={q.data.sessions.recording ?? 0} testId="stat-recording" />
            <Stat label={t("dashboard.raysOnline")} value={t("dashboard.ofTotal", { value: q.data.rays.online, total: q.data.rays.total })} href={can("listRays") ? "/rays" : undefined} testId="stat-rays" />
            <Stat label={t("dashboard.raysOffline")} value={q.data.rays.offline} testId="stat-offline" />
            <Stat label={t("dashboard.issuesCritical")} value={q.data.open_issues.critical} href="/issues" testId="stat-critical" />
            <Stat label={t("dashboard.issuesWarning")} value={q.data.open_issues.warning} href="/issues" testId="stat-warning" />
          </div>
          <section className="panel" aria-labelledby="components-title">
            <h2 id="components-title">{t("dashboard.components")}</h2>
            <DataTable<Component>
              caption={t("dashboard.components")}
              testId="components"
              columns={[
                { key: "kind", header: t("field.kind"), render: (c) => t(`enum.componentKind.${c.kind}` as MessageKey) },
                { key: "name", header: t("field.name"), render: (c) => c.name ?? c.id },
                { key: "state", header: t("field.state"), render: (c) => <StateBadge value={c.state} label={t(`enum.componentState.${c.state}` as MessageKey)} /> },
                { key: "version", header: t("field.version"), render: (c) => c.version ?? "" },
                { key: "revision", header: t("field.configRevision"), render: (c) => (c.config_revision === null || c.config_revision === undefined ? "" : String(c.config_revision)) },
                { key: "seen", header: t("field.lastSeen"), render: (c) => dt(c.last_seen_at) },
              ]}
              rows={q.data.components}
              rowKey={(c) => `${c.kind}-${c.id}`}
              empty={t("list.empty")}
            />
          </section>
          <section className="panel" aria-labelledby="denials-title">
            <h2 id="denials-title">{t("dashboard.denials")}</h2>
            <DataTable<Denial>
              caption={t("dashboard.denials")}
              testId="denials"
              columns={[
                { key: "time", header: t("field.time"), render: (d) => dt(d.time) },
                { key: "user", header: t("field.user"), render: (d) => d.user?.display_name ?? d.user?.subject ?? "" },
                { key: "app", header: t("field.application"), render: (d) => <RefLabel source={refs.applications} id={d.application_id} /> },
                { key: "reason", header: t("field.reason"), render: (d) => t(`reason.${d.reason}` as MessageKey) },
                {
                  key: "audit",
                  header: t("field.auditEvent"),
                  render: (d) => (d.audit_event_id && can("getAuditEvent") ? <Link href={`/audit-events/${encodeURIComponent(d.audit_event_id)}`}>{t("dashboard.openAudit")}</Link> : null),
                },
              ]}
              rows={q.data.recent_denials}
              rowKey={(d) => `${d.time}-${d.application_id}-${d.audit_event_id ?? ""}`}
              empty={t("dashboard.noDenials")}
            />
          </section>
        </>
      ) : null}
    </section>
  );
}
