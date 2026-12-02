import { Card, Layout } from "../components/Layout.tsx";
import { useI18n } from "../i18n/I18nProvider.tsx";

export function LoggedOut() {
  const { t } = useI18n();
  return (
    <Layout narrow>
      <Card testId="logged-out">
        <h1>{t("loggedOut.title")}</h1>
        <p>{t("loggedOut.body")}</p>
        <a className="button button-primary" href="/">
          {t("loggedOut.signInAgain")}
        </a>
      </Card>
    </Layout>
  );
}
