import { Card, Layout } from "../components/Layout.tsx";
import { displayableCode, displayableRequestId, errorMessage } from "../errors.ts";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { Location } from "../router.ts";

export function ErrorCard({ code, requestId, home = "/" }: { code?: string | null | undefined; requestId?: string | null | undefined; home?: string }) {
  const { t } = useI18n();
  const shownCode = displayableCode(code);
  const shownId = displayableRequestId(requestId);
  const message = errorMessage(code);
  return (
    <Card testId="error">
      <h1>{t("error.title")}</h1>
      <p>{t(message)}</p>
      {shownCode && message === "error.body" && <p className="muted">{t("error.code", { code: shownCode })}</p>}
      {shownId && <p className="muted mono">{t("common.requestId", { id: shownId })}</p>}
      <div className="actions">
        <a className="button button-primary" href={home} data-testid={message === "error.loginExpired" ? "error-sign-in-again" : undefined}>
          {message === "error.loginExpired" ? t("error.signInAgain") : t("common.backToLauncher")}
        </a>
      </div>
    </Card>
  );
}

/**
 * Portal error page. The data plane redirects here when the identity
 * provider callback fails (IF-6 completeLogin): /error?code=&request_id=.
 */
export function ErrorPage({ location }: { location: Location }) {
  return (
    <Layout narrow>
      <ErrorCard code={location.query.get("code")} requestId={location.query.get("request_id")} />
    </Layout>
  );
}
