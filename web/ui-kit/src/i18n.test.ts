// Language handling of the UI kit (FR-UI-01, ADR-0057).
import { test } from "node:test";
import assert from "node:assert/strict";
import { compareCatalogs, detectLanguage, format, pluralProblems, formatDateTime, isLanguage, languageNames, languages, placeholders } from "./i18n.ts";

test("shipped languages are detected from the browser; the stored choice wins (FR-UI-01)", () => {
  assert.equal(detectLanguage(["de-AT", "en"]), "de");
  assert.equal(detectLanguage(["fr-FR", "cs"]), "cs");
  assert.equal(detectLanguage(["fr-FR", "es"]), "en");
  assert.equal(detectLanguage(["it-IT"]), "it");
  assert.equal(detectLanguage(["ru-RU"]), "ru");
  assert.equal(detectLanguage(["bg"]), "bg");
  assert.equal(detectLanguage(["ro-MD"]), "ro-MD");
  assert.equal(detectLanguage(["ro"]), "ro-MD");
  assert.equal(detectLanguage(["mo"]), "ro-MD");
  assert.equal(detectLanguage(["de-DE"], "en"), "en");
  assert.equal(detectLanguage(["de-DE"], "ro-MD"), "ro-MD");
  assert.equal(detectLanguage(["en"], "xx"), "en");
});

test("every shipped language has a name and formats dates (FR-UI-01)", () => {
  assert.deepEqual([...languages].sort(), ["bg", "cs", "de", "en", "it", "ro-MD", "ru"]);
  for (const lang of languages) {
    assert.ok(isLanguage(lang));
    assert.ok(languageNames[lang].length > 0);
    assert.notEqual(formatDateTime("2026-11-27T20:00:00Z", lang), "");
  }
  assert.equal(isLanguage("ro"), false);
});

test("placeholders are filled and compared between catalogs (FR-UI-01)", () => {
  assert.equal(format("{what} saved by {who}", { what: "Policy", who: "carol" }), "Policy saved by carol");
  assert.deepEqual(placeholders("{a} and {b}"), ["a", "b"]);
  const problems = compareCatalogs({ a: "x {n}", b: "y", c: "" }, { a: "x", b: "y", d: "z" });
  assert.ok(problems.some((p) => p.startsWith("a: placeholders differ")));
  assert.ok(problems.includes("c: missing in de"));
  assert.ok(problems.includes("d: missing in en"));
});

test("plural blocks pick the form of the language (FR-UI-01, ADR-0057)", () => {
  const t = "{n, plural, =0 {nothing} one {# item} few {# items (few)} other {# items}} at {time}";
  assert.equal(format(t, { n: 0, time: "9:00" }), "nothing at 9:00");
  assert.equal(format(t, { n: 1, time: "9:00" }), "1 item at 9:00");
  assert.equal(format(t, { n: 2, time: "9:00" }, "en"), "2 items at 9:00");
  assert.equal(format(t, { n: 2, time: "9:00" }, "cs"), "2 items (few) at 9:00");
  assert.equal(format(t, { n: 7, time: "9:00" }, "cs"), "7 items at 9:00");
  assert.equal(format(t, { time: "9:00" }), "{n, plural, =0 {nothing} one {# item} few {# items (few)} other {# items}} at 9:00");
  assert.deepEqual(placeholders(t), ["n", "time"]);
  assert.deepEqual(pluralProblems({ k: "{n, plural, one {#} other {#}}" }, "cs"), ['k: plural without "few" in cs']);
  assert.deepEqual(pluralProblems({ k: "{n, plural, one {#}}" }, "en"), ['k: plural without "other" in en']);
  assert.deepEqual(pluralProblems({ k: "{n, plural, one {#} other {#}}" }, "it"), []);
});
