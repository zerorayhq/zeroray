import { useI18n } from "../i18n/I18nProvider.tsx";
import { isLanguage, languageNames, languages } from "../i18n/i18n.ts";

export function LanguageSwitch() {
  const { language, setLanguage, t } = useI18n();
  return (
    <label className="language-switch">
      <span className="visually-hidden">{t("lang.label")}</span>
      <select
        value={language}
        onChange={(event) => setLanguage(isLanguage(event.target.value) ? event.target.value : "en")}
        aria-label={t("lang.label")}
        data-testid="language-switch"
      >
        {languages.map((lang) => (
          <option key={lang} value={lang} lang={lang}>
            {languageNames[lang]}
          </option>
        ))}
      </select>
    </label>
  );
}
