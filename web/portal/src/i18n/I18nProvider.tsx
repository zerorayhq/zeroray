import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { detectLanguage, isLanguage, translate, type Language, type MessageKey, type Params } from "./i18n.ts";

const storageKey = "zeroray.portal.language";

function readStored(): string | null {
  try {
    return window.localStorage.getItem(storageKey);
  } catch {
    return null;
  }
}

function writeStored(language: Language): void {
  try {
    window.localStorage.setItem(storageKey, language);
  } catch {
    // Storage can be unavailable (private mode, blocked site data); the
    // choice then lasts for this page only.
  }
}

export function initialLanguage(): Language {
  return detectLanguage(navigator.languages ?? [navigator.language], readStored());
}

interface I18n {
  language: Language;
  setLanguage: (language: Language) => void;
  t: (key: MessageKey, params?: Params) => string;
}

const I18nContext = createContext<I18n | null>(null);

export function I18nProvider({ children, language: forced }: { children: ReactNode; language?: Language }) {
  const [language, setLanguageState] = useState<Language>(forced ?? initialLanguage);

  useEffect(() => {
    document.documentElement.lang = language;
    document.title = translate(language, "app.name");
  }, [language]);

  const setLanguage = useCallback((next: Language) => {
    writeStored(next);
    setLanguageState(next);
  }, []);

  const value = useMemo<I18n>(
    () => ({ language, setLanguage, t: (key, params) => translate(language, key, params) }),
    [language, setLanguage],
  );
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18n {
  const value = useContext(I18nContext);
  if (!value) {
    throw new Error("useI18n outside I18nProvider");
  }
  return value;
}

/** The user's language for this page, readable outside React (API headers). */
export function currentLanguage(): Language {
  const lang = document.documentElement.lang;
  return isLanguage(lang) ? lang : "en";
}
