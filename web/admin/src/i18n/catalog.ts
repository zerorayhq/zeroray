// The admin UI catalog (FR-UI-01, ADR-0057). Every language file is typed
// against the English keys, so a key missing in any language fails the type
// check and therefore the build; catalog.test.ts also compares placeholders
// and empty values.
import { format, type Language, type Params } from "@zeroray/ui-kit";
import { bg } from "./bg.ts";
import { cs } from "./cs.ts";
import { de } from "./de.ts";
import { en, type MessageKey } from "./en.ts";
import { it } from "./it.ts";
import { roMD } from "./ro-MD.ts";
import { ru } from "./ru.ts";

export type { MessageKey };

export const catalogs: Record<Language, Record<MessageKey, string>> = { en, de, it, ru, bg, cs, "ro-MD": roMD };

export function translate(language: Language, key: MessageKey, params?: Params): string {
  return format(catalogs[language][key], params, language);
}
