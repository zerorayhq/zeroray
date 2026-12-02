import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { detectLanguage, formatDateTime, setApiLanguage, type Language, type Params } from "@zeroray/ui-kit";
import { translate, type MessageKey } from "./catalog.ts";

const storageKey = "zeroray.admin.language";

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
    // Storage can be unavailable; the choice then lasts for this page only.
  }
}

export interface I18n {
  language: Language;
  setLanguage: (language: Language) => void;
  t: (key: MessageKey, params?: Params) => string;
  dt: (value: string | null | undefined) => string;
}

const I18nContext = createContext<I18n | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [language, setLanguageState] = useState<Language>(() =>
    detectLanguage(navigator.languages ?? [navigator.language], readStored()),
  );

  useEffect(() => {
    document.documentElement.lang = language;
    document.title = translate(language, "app.title");
    setApiLanguage(language);
  }, [language]);

  const setLanguage = useCallback((next: Language) => {
    writeStored(next);
    setLanguageState(next);
  }, []);

  const value = useMemo<I18n>(
    () => ({
      language,
      setLanguage,
      t: (key, params) => translate(language, key, params),
      dt: (v) => formatDateTime(v, language),
    }),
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
