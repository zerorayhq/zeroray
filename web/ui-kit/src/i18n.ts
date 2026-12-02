// Language helpers shared by the ZeroRay web applications (FR-UI-01,
// ADR-0057). Pure functions, so node --test can run them.

/**
 * The shipped UI languages. The values are BCP 47 tags and go into the html
 * lang attribute and Accept-Language as they are. Moldovan is Romanian as
 * used in Moldova (ro-MD).
 */
export type Language = "en" | "de" | "it" | "ru" | "bg" | "cs" | "ro-MD";

export const languages: readonly Language[] = ["en", "de", "it", "ru", "bg", "cs", "ro-MD"];

/** Each language's own name, shown in language switches untranslated. */
export const languageNames: Readonly<Record<Language, string>> = {
  en: "English",
  de: "Deutsch",
  it: "Italiano",
  ru: "Русский",
  bg: "Български",
  cs: "Čeština",
  "ro-MD": "Română (Moldova)",
};

/** Locale used to format dates and numbers in each UI language. */
const dateLocales: Readonly<Record<Language, string>> = {
  en: "en-GB",
  de: "de-DE",
  it: "it-IT",
  ru: "ru-RU",
  bg: "bg-BG",
  cs: "cs-CZ",
  "ro-MD": "ro-MD",
};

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
 * Picks the UI language: a stored user choice wins, then the first browser
 * language whose primary subtag ships; anything else falls back to English.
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

// Plural blocks follow a small subset of ICU MessageFormat:
//   {count, plural, =0 {none} one {# entry} few {# entries} other {# entries}}
// The form is chosen with Intl.PluralRules for the UI language; "#" stands
// for the number. Form bodies hold plain text and "#" only, no nested braces.
const pluralBlock = /\{([a-zA-Z0-9_]+), plural,((?:\s*(?:=\d+|zero|one|two|few|many|other)\s*\{[^{}]*\})+)\s*\}/g;
const pluralForm = /(=\d+|zero|one|two|few|many|other)\s*\{([^{}]*)\}/g;
const simplePlaceholder = /\{([a-zA-Z0-9_]+)\}/g;

function pluralForms(body: string): Map<string, string> {
  return new Map([...body.matchAll(pluralForm)].map((m) => [m[1] ?? "", m[2] ?? ""]));
}

/**
 * Replaces {name} placeholders and resolves plural blocks for the given
 * language (a BCP 47 tag; English when omitted). A placeholder without a
 * value stays visible, and so does a plural block without a numeric value.
 */
export function format(template: string, params?: Params, language: string = "en"): string {
  if (!params) {
    return template;
  }
  const withPlurals = template.replace(pluralBlock, (match, name: string, body: string) => {
    if (!Object.prototype.hasOwnProperty.call(params, name)) return match;
    const n = Number(params[name]);
    if (!Number.isFinite(n)) return match;
    const forms = pluralForms(body);
    const form = forms.get(`=${n}`) ?? forms.get(new Intl.PluralRules(language).select(n)) ?? forms.get("other") ?? "";
    return form.replace(/#/g, String(params[name]));
  });
  return withPlurals.replace(simplePlaceholder, (match, name: string) =>
    Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match,
  );
}

/** The placeholder names used in a template, including plural arguments, sorted and unique. */
export function placeholders(template: string): string[] {
  const names = new Set<string>();
  const rest = template.replace(pluralBlock, (_match, name: string) => {
    names.add(name);
    return "";
  });
  for (const m of rest.matchAll(simplePlaceholder)) names.add(m[1] ?? "");
  return [...names].sort();
}

/**
 * Lists plural problems of one catalog for its language: a plural block
 * without an "other" form, or without a form for a category the language
 * uses for whole numbers (for example "few" in Czech, Russian and Romanian).
 */
export function pluralProblems(catalog: Readonly<Record<string, string>>, language: string): string[] {
  const rules = new Intl.PluralRules(language);
  const needed = new Set<string>();
  for (let n = 0; n <= 200; n++) needed.add(rules.select(n));
  const problems: string[] = [];
  for (const [key, value] of Object.entries(catalog)) {
    for (const m of value.matchAll(pluralBlock)) {
      const forms = pluralForms(m[2] ?? "");
      if (!forms.has("other")) problems.push(`${key}: plural without "other" in ${language}`);
      for (const category of needed) {
        if (!forms.has(category) && category !== "other") problems.push(`${key}: plural without "${category}" in ${language}`);
      }
    }
  }
  return problems;
}

/**
 * Compares two catalogs and lists every problem: keys missing in either
 * language, empty values and placeholder mismatches (FR-UI-01).
 */
export function compareCatalogs(
  a: Readonly<Record<string, string>>,
  b: Readonly<Record<string, string>>,
  names: readonly [string, string] = ["en", "de"],
): string[] {
  const problems: string[] = [];
  for (const key of Object.keys(a)) {
    if (!(key in b)) problems.push(`${key}: missing in ${names[1]}`);
  }
  for (const key of Object.keys(b)) {
    if (!(key in a)) problems.push(`${key}: missing in ${names[0]}`);
  }
  for (const [key, value] of Object.entries(a)) {
    const other = b[key];
    if (other === undefined) continue;
    if (value.trim() === "") problems.push(`${key}: empty in ${names[0]}`);
    if (other.trim() === "") problems.push(`${key}: empty in ${names[1]}`);
    if (placeholders(value).join(",") !== placeholders(other).join(",")) {
      problems.push(`${key}: placeholders differ (${placeholders(value).join(",")} vs ${placeholders(other).join(",")})`);
    }
  }
  return problems;
}

/** Formats an ISO date-time for display in the UI language, or "" for null. */
export function formatDateTime(value: string | null | undefined, language: Language): string {
  if (!value) return "";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString(dateLocales[language], {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    timeZoneName: "short",
  });
}
