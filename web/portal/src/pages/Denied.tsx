import { isDenyReason, startLoginURL, type DenyReason } from "../api.ts";
import { Card, Layout } from "../components/Layout.tsx";
import { displayableRequestId } from "../errors.ts";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { MessageKey } from "../i18n/i18n.ts";
import type { Location } from "../router.ts";
import type { Me } from "../api.ts";
import { useApplications } from "../queries.ts";

export function reasonKey(reason: DenyReason): MessageKey {
  return `denied.reason.${reason}`;
}

/**
 * Where the second-factor denial's button goes (FR-IDN-04): a new identity
 * provider login (/auth/start?prompt=login) that comes back to returnTo.
 */
export function secondFactorLoginURL(returnTo: string): string {
  return startLoginURL({ prompt: "login", returnTo });
}

export function DeniedCard({
  name,
  reason,
  requestId,
  home = "/",
  signInHref,
}: {
  name?: string | undefined;
  reason: string | null;
  requestId: string | null;
  home?: string;
  /** For reason second_factor_required: the fresh login that may fix the denial. */
  signInHref?: string | undefined;
}) {
  const { t } = useI18n();
  const shownId = displayableRequestId(requestId);
  return (
    <Card testId="denied">
      <div className="status-icon status-icon-denied" aria-hidden="true" />
      <h1>{t("denied.title")}</h1>
      <p>{name ? t("denied.body", { name }) : t("denied.bodyGeneric")}</p>
      {isDenyReason(reason) && (
        <p className="reason" data-testid="denied-reason" data-reason={reason}>
          {t(reasonKey(reason))}
        </p>
      )}
      {shownId && (
        <>
          <p className="muted">{t("denied.contact")}</p>
          <p className="muted mono" data-testid="request-id">
            {t("common.requestId", { id: shownId })}
          </p>
        </>
      )}
      <div className="actions">
        {reason === "second_factor_required" && signInHref && (
          <a className="button button-primary" href={signInHref} data-testid="denied-sign-in">
            {t("denied.signInAgain")}
          </a>
        )}
        <a className={reason === "second_factor_required" && signInHref ? "button button-secondary" : "button button-primary"} href={home}>
          {t("common.backToLauncher")}
        </a>
      </div>
    </Card>
  );
}

/** Access-denied page after a launch (flow A step 6). */
export function Denied({ me, location }: { me: Me; location: Location }) {
  const apps = useApplications();
  const id = location.query.get("application");
  const name = apps.data?.find((a) => a.id === id)?.name;
  // After the new login the application is launched again.
  const back = id ? `${window.location.origin}/launch/${encodeURIComponent(id)}` : `${window.location.origin}/`;
  return (
    <Layout me={me} narrow>
      <DeniedCard
        name={name}
        reason={location.query.get("reason")}
        requestId={location.query.get("request_id")}
        signInHref={secondFactorLoginURL(back)}
      />
    </Layout>
  );
}
