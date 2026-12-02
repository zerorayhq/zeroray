// Pure i18n helpers, kept free of React so node --test can run them.
import { bg } from "./bg.ts";
import { cs } from "./cs.ts";
import { de } from "./de.ts";
import { en, type MessageKey } from "./en.ts";
import { it } from "./it.ts";
import { roMD } from "./ro-MD.ts";
import { ru } from "./ru.ts";

/**
 * The shipped UI languages (FR-UI-01, ADR "Additional UI languages"). The
 * values are BCP 47 tags and go into the html lang attribute as they are.
 * Moldovan is Romanian as used in Moldova (ro-MD).
 */
export type Language = "en" | "de" | "it" | "ru" | "bg" | "cs" | "ro-MD";
export type { MessageKey };

export const languages: readonly Language[] = ["en", "de", "it", "ru", "bg", "cs", "ro-MD"];

/** Each language's own name, shown in the language switch untranslated. */
export const languageNames: Readonly<Record<Language, string>> = {
  en: "English",
  de: "Deutsch",
  it: "Italiano",
  ru: "Русский",
  bg: "Български",
  cs: "Čeština",
  "ro-MD": "Română (Moldova)",
};

export const catalogs: Record<Language, Record<MessageKey, string>> = { en, de, it, ru, bg, cs, "ro-MD": roMD };

/** Browser primary subtags mapped to a shipped language; "mo" is the retired Moldovan tag. */
const primaryLanguage: Readonly<Record<string, Language>> = {
  en: "en",
  de: "de",
  it: "it",
  ru: "ru",
  bg: "bg",
  cs: "cs",
  ro: "ro-MD",
  mo: "ro-MD",
};

export function isLanguage(value: unknown): value is Language {
  return typeof value === "string" && (languages as readonly string[]).includes(value);
}

export type Params = Readonly<Record<string, string | number>>;

/**
 * Picks the portal language from the browser's preferred languages
 * (section 5.7): the first entry whose primary language ships wins; anything
 * else falls back to English. A stored user choice takes precedence.
 */
export function detectLanguage(preferred: readonly string[], stored?: string | null): Language {
  if (isLanguage(stored)) {
    return stored;
  }
  for (const tag of preferred) {
    const match = primaryLanguage[tag.toLowerCase().split("-")[0] ?? ""];
    if (match) {
      return match;
    }
  }
  return "en";
}

/** Replaces {name} placeholders. A placeholder without a value stays visible. */
export function format(template: string, params?: Params): string {
  if (!params) {
    return template;
  }
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name: string) =>
    Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match,
  );
}

export function translate(language: Language, key: MessageKey, params?: Params): string {
  return format(catalogs[language][key], params);
}

/** The placeholder names used in a template, sorted. */
export function placeholders(template: string): string[] {
  return [...template.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1] ?? "").sort();
}
