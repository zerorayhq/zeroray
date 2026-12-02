import { Alert } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { useSession } from "../session.tsx";
import { PageHeader } from "./PageHeader.tsx";
import { Link } from "./Link.tsx";

/**
 * Shown when a role navigates directly to a page or control it may not use
 * (section 5.9, WS7 acceptance criteria). The API would refuse with 403 too.
 */
export function PermissionPage() {
  const { t } = useI18n();
  const { principal } = useSession();
  return (
    <section data-testid="permission-page">
      <PageHeader title={t("permission.title")} />
      <Alert tone="warning" title={t("permission.lead")}>
        <p>{t("permission.roles", { roles: principal.roles.map((r) => t(`role.${roleKey(r)}`)).join(", ") })}</p>
      </Alert>
      <p>
        <Link href="/">{t("permission.back")}</Link>
      </p>
    </section>
  );
}

export function roleKey(role: string): "system" | "policy" | "auditor" {
  return role === "System Administrator" ? "system" : role === "Policy Administrator" ? "policy" : "auditor";
}
