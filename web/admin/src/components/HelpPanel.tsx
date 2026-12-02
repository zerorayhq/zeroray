// The context help panel (section 5.8, FR-ADM-01): the page's help in the
// UI language, rendered from the Markdown shipped with the product.
import { Button, Markdown, navigate } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { helpSource, type HelpKey } from "../help.ts";

export function HelpPanel({ page, onClose }: { page: HelpKey; onClose: () => void }) {
  const { t, language } = useI18n();
  return (
    <aside className="help-panel" aria-labelledby="help-title" data-testid="help-panel" lang={language}>
      <div className="help-header">
        <h2 id="help-title">{t("help.title")}</h2>
        <Button variant="ghost" onClick={onClose} data-testid="help-close">
          {t("help.close")}
        </Button>
      </div>
      <div data-testid="help-content" data-help-page={page}>
        <Markdown
          source={helpSource(language, page)}
          headingOffset={2}
          onLocalLink={(href) => {
            if (href.startsWith("/")) {
              navigate(href);
              return true;
            }
            return false;
          }}
        />
      </div>
    </aside>
  );
}
