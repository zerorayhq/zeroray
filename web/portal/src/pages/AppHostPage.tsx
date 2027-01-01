import { useEffect } from "react";
import { Card, Layout } from "../components/Layout.tsx";
import { Spinner } from "../components/Spinner.tsx";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { Location } from "../router.ts";
import { appHostLoginURL, appHostReturnTo } from "../returnTo.ts";
import { DeniedCard } from "./Denied.tsx";
import { ErrorCard } from "./ErrorPage.tsx";

const pendingRetryMs = 3000;

// On an application host "/" is the application itself, which would only
// repeat the denial, and the page cannot derive the configurable portal
// hostname. IF-6 appHostPortal redirects to the portal launcher and, unlike
// /.zeroray/logout, keeps the application cookie and the portal session
// (FR-ACC-01, FR-IDN-06).
const portalHref = "/.zeroray/portal";

/**
 * Pages under the reserved prefix /.zeroray/ of an application host
 * (IF-6): denied and error. They make no API call, because the Portal API
 * lives on the portal host only. With reason pending the page waits and
 * opens the denied path again (return_to, ADR-0094 item 4), which repeats
 * the authorization and lands on the requested page once it is allowed.
 */
export function AppHostPage({ location, kind }: { location: Location; kind: "denied" | "error" }) {
  const { t } = useI18n();
  const reason = location.query.get("reason");
  const pending = kind === "denied" && reason === "pending";
  // A validated same-host path, "/" when missing or refused.
  const back = appHostReturnTo(location.query.get("return_to"));

  useEffect(() => {
    if (!pending) return;
    const timer = window.setTimeout(() => window.location.assign(back), pendingRetryMs);
    return () => window.clearTimeout(timer);
  }, [pending, back]);

  let content;
  if (pending) {
    content = (
      <Card testId="pending">
        <h1>{t("pending.title")}</h1>
        <p>{t("denied.bodyGeneric")}</p>
        <Spinner />
      </Card>
    );
  } else if (kind === "denied") {
    // FR-IDN-04: a fresh login with a second factor goes through
    // /.zeroray/login on this host and returns to the denied path.
    content = (
      <DeniedCard
        reason={reason}
        requestId={location.query.get("request_id")}
        home={portalHref}
        signInHref={appHostLoginURL(back)}
      />
    );
  } else {
    content = <ErrorCard code={location.query.get("code")} requestId={location.query.get("request_id")} home={portalHref} />;
  }
  return (
    <Layout narrow home={portalHref}>
      {content}
    </Layout>
  );
}
