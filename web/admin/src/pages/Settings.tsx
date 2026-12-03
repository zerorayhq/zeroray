// System settings (section 5.8): a single resource, read by every role and
// written by System Administrators, with the same 412 merge prompt.
import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, Spinner, api } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { useSession } from "../session.tsx";
import type { FieldDef } from "../resources/types.ts";
import { refs } from "../resources/defs.tsx";
import { project } from "../resources/form.ts";
import { ApproverIdpWarningNote } from "../access/approverIdp.tsx";
import { displayValue } from "../resources/display.tsx";
import { PageHeader } from "../components/PageHeader.tsx";
import { PermissionPage } from "../components/PermissionPage.tsx";
import { ErrorView } from "../components/ErrorView.tsx";
import { ResourceForm } from "../components/ResourceForm.tsx";

type Item = Record<string, unknown>;

export const settingsFields: readonly FieldDef[] = [
  { path: "session.idle_timeout_seconds", label: "field.idleTimeout", hint: "hint.seconds", kind: "number", min: 300, max: 86400 },
  { path: "session.absolute_lifetime_seconds", label: "field.absoluteLifetime", hint: "hint.seconds", kind: "number", min: 900, max: 604800 },
  { path: "recording.default_retention_days", label: "field.recordingRetentionDefault", kind: "number", min: 1, max: 3650 },
  { path: "recording.notice.en", label: "field.noticeEn", hint: "hint.notice", kind: "textarea", required: true },
  { path: "recording.notice.de", label: "field.noticeDe", hint: "hint.notice", kind: "textarea", required: true },
  { path: "audit.retention_days", label: "field.auditRetention", kind: "number", min: 30, max: 3650 },
  { path: "policy.webhook_pending_timeout_seconds", label: "field.pendingTimeout", hint: "hint.pendingTimeout", kind: "number", min: 1, max: 120 },
  // How long an access request waits for a decision (FR-POL-09, priority L, ADR-0069).
  { path: "policy.access_request_pending_timeout_seconds", label: "field.accessRequestTimeout", hint: "hint.accessRequestTimeout", kind: "number", min: 3600, max: 604800 },
  // The identity provider approvers must log in through (FR-ADM-05, ADR-0069
  // decision 5, amendment #147): a choice of the providers or "not set"
  // (sent as null), with the warning of UI flow 5 for the chosen value.
  {
    path: "policy.access_approver_idp_id",
    label: "field.accessApproverIdp",
    hint: "hint.accessApproverIdp",
    kind: "ref",
    ref: refs.identityProviders,
    nullable: true,
    emptyLabel: "approverIdp.notSet",
    note: (v) => <ApproverIdpWarningNote value={v["policy.access_approver_idp_id"]} />,
  },
  { path: "upstream_trust.ca_bundle_pem", label: "field.upstreamTrust", hint: "hint.upstreamTrust", kind: "pem" },
  { path: "break_glass.enabled", label: "field.breakGlass", hint: "hint.breakGlass", kind: "checkbox" },
];

export function SettingsPage() {
  const { t, dt } = useI18n();
  const { can } = useSession();
  const qc = useQueryClient();
  const [saved, setSaved] = useState(false);
  const q = useQuery({ queryKey: ["item", "/settings"], enabled: can("getSettings"), queryFn: async () => api.get<Item>("/settings") });
  if (!can("getSettings")) return <PermissionPage />;
  if (q.isPending) return <Spinner label={t("common.loading")} />;
  if (q.error) return <ErrorView error={q.error} />;
  const item = q.data.data;
  const writable = can("updateSettings");
  return (
    <section data-testid="settings">
      <PageHeader title={t("nav.settings")}>
        <p className="muted">{t("settings.meta", { domain: String(item.base_domain ?? ""), time: dt(String(item.updated_at ?? "")) })}</p>
      </PageHeader>
      {saved ? (
        <Alert tone="success" testId="settings-saved">
          <p>{t("flash.saved")}</p>
        </Alert>
      ) : null}
      {writable ? (
        <ResourceForm<Item>
          key={q.data.etag ?? "x"}
          fields={settingsFields}
          mode="update"
          path="/settings"
          item={item}
          etag={q.data.etag}
          testId="settings-form"
          onSaved={({ item: next, etag }) => {
            qc.setQueryData(["item", "/settings"], { data: next, etag, status: 200 });
            setSaved(true);
            void qc.invalidateQueries({ queryKey: ["item", "/settings"] });
          }}
        />
      ) : (
        <dl className="details" data-testid="readonly-fields">
          {settingsFields.map((f) => (
            <div key={f.path}>
              <dt>{t(f.label)}</dt>
              <dd>
                {displayValue(f, item, { t, dt })}
                {f.note ? f.note(project(settingsFields, item)) : null}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </section>
  );
}
