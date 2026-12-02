import type { Me } from "../api.ts";
import { Card, Layout } from "../components/Layout.tsx";
import { useI18n } from "../i18n/I18nProvider.tsx";

export function NotFound({ me }: { me?: Me | null }) {
  const { t } = useI18n();
  return (
    <Layout me={me} narrow>
      <Card testId="not-found">
        <h1>{t("notFound.title")}</h1>
        <p>{t("notFound.body")}</p>
        <div className="actions">
          <a className="button button-primary" href="/">
            {t("common.backToLauncher")}
          </a>
        </div>
      </Card>
    </Layout>
  );
}
