// FR-UI-01: the portal catalog is complete in every shipped language.
import assert from "node:assert/strict";
import { test } from "node:test";
import { catalogs, detectLanguage, format, isLanguage, languageNames, languages, placeholders, translate } from "./i18n.ts";

test("FR-UI-01: every catalog has the same keys as English", () => {
  const en = Object.keys(catalogs.en).sort();
  for (const lang of languages) {
    assert.deepEqual(Object.keys(catalogs[lang]).sort(), en, `keys of ${lang}`);
  }
});

test("FR-UI-01: every string is non-empty and uses the same placeholders in every language", () => {
  for (const key of Object.keys(catalogs.en) as (keyof typeof catalogs.en)[]) {
    for (const lang of languages) {
      assert.ok(catalogs[lang][key].trim().length > 0, `${lang} ${key} is empty`);
      assert.deepEqual(placeholders(catalogs[lang][key]), placeholders(catalogs.en[key]), `placeholders of ${lang} ${key}`);
    }
  }
});

test("FR-UI-01: English, German, Italian, Russian, Bulgarian, Czech and Romanian (Moldova) ship", () => {
  assert.deepEqual([...languages].sort(), ["bg", "cs", "de", "en", "it", "ro-MD", "ru"]);
  for (const lang of languages) {
    assert.ok(languageNames[lang].length > 0, `name of ${lang}`);
  }
});

test("FR-UI-01: language follows the browser and a stored choice wins", () => {
  assert.equal(detectLanguage(["de-AT", "en"]), "de");
  assert.equal(detectLanguage(["fr-FR", "en-GB"]), "en");
  assert.equal(detectLanguage(["cs-CZ"]), "cs");
  assert.equal(detectLanguage(["it-CH", "de"]), "it");
  assert.equal(detectLanguage(["ru"]), "ru");
  assert.equal(detectLanguage(["bg-BG"]), "bg");
  assert.equal(detectLanguage(["ro-MD"]), "ro-MD");
  assert.equal(detectLanguage(["ro-RO"]), "ro-MD");
  assert.equal(detectLanguage(["mo"]), "ro-MD");
  assert.equal(detectLanguage(["sk-SK", "pl"]), "en");
  assert.equal(detectLanguage([]), "en");
  assert.equal(detectLanguage(["de-DE"], "en"), "en");
  assert.equal(detectLanguage(["en-US"], "de"), "de");
  assert.equal(detectLanguage(["en-US"], "cs"), "cs");
  assert.equal(detectLanguage(["en-US"], "ro-MD"), "ro-MD");
  assert.equal(detectLanguage(["en-US"], "xx"), "en");
  assert.equal(isLanguage("ro"), false);
});

test("placeholders are replaced and unknown ones stay visible", () => {
  assert.equal(format("Open {name}", { name: "CRM" }), "Open CRM");
  assert.equal(format("{a} and {b}", { a: 1 }), "1 and {b}");
  assert.equal(translate("de", "launcher.open", { name: "CRM" }), "CRM öffnen");
  assert.equal(translate("cs", "launcher.open", { name: "CRM" }), "Otevřít CRM");
});
