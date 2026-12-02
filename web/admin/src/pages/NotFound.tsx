import { useI18n } from "../i18n/I18nProvider.tsx";
import { PageHeader } from "../components/PageHeader.tsx";
import { Link } from "../components/Link.tsx";

export function NotFound() {
  const { t } = useI18n();
  return (
    <section data-testid="not-found">
      <PageHeader title={t("notFound.title")} />
      <p>{t("notFound.text")}</p>
      <Link href="/">{t("permission.back")}</Link>
    </section>
  );
}
