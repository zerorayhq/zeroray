// FR-UI-01: the admin UI catalog is complete in every shipped language (ADR-0057).
import { test } from "node:test";
import assert from "node:assert/strict";
import { compareCatalogs, format, pluralProblems } from "../../../ui-kit/src/i18n.ts";
import { bg } from "./bg.ts";
import { cs } from "./cs.ts";
import { de } from "./de.ts";
import { en } from "./en.ts";
import { it } from "./it.ts";
import { roMD } from "./ro-MD.ts";
import { ru } from "./ru.ts";

const others: Record<string, Record<string, string>> = { de, it, ru, bg, cs, "ro-MD": roMD };

for (const [name, catalog] of Object.entries(others)) {
  test(`FR-UI-01: English and ${name} catalogs have the same keys and placeholders`, () => {
    assert.deepEqual(compareCatalogs(en, catalog, ["en", name]), []);
  });
}

for (const [name, catalog] of Object.entries({ en, ...others })) {
  test(`FR-UI-01: plural blocks in ${name} cover every form the language uses`, () => {
    assert.deepEqual(pluralProblems(catalog, name), []);
  });
}

test("FR-UI-01: counts use the plural form of the UI language", () => {
  const catalogs: Record<string, Record<string, string>> = { en, ...others };
  const translate = (lang: string, key: string, params: Record<string, string | number>) => format(catalogs[lang]?.[key] ?? "", params, lang);
  assert.equal(translate("cs", "recording.chunks", { count: 1 }), "1 část");
  assert.equal(translate("cs", "recording.chunks", { count: 3 }), "3 části");
  assert.equal(translate("cs", "recording.chunks", { count: 5 }), "5 částí");
  assert.equal(translate("it", "policy.issue.listTooLong", { max: 1 }), "Al massimo 1 voce.");
  assert.equal(translate("ru", "form.error.minLength", { min: 5 }), "Введите не менее 5 символов.");
  assert.equal(translate("ro-MD", "recording.chunks", { count: 20 }), "20 de fragmente");
  assert.equal(translate("en", "audit.checked", { count: 1, time: "10:00" }), "1 entry checked at 10:00.");
});
