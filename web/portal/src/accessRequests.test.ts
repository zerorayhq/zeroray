// FR-POL-09 (ADR-0069): the request form follows the IF-6 schema of
// AccessRequestCreate, and every refusal and status has its own message.
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  cancelRefusalMessage,
  characterCount,
  customDurationProblem,
  durationLabel,
  durationPresets,
  grantKey,
  justificationProblem,
  refusalMessage,
  statusKey,
} from "./accessRequests.ts";
import { catalogs } from "./i18n/i18n.ts";

// The IF-6 pattern of AccessRequestCreate.justification, verbatim.
const pattern = /^[^\x00-\x09\x0B-\x1F\x7F-\x9F]*[^\x00-\x20\x7F-\xA0][^\x00-\x09\x0B-\x1F\x7F-\x9F]*$/u;

test("FR-POL-09: presets are 1, 2, 4 and 8 hours within the application's maximum", () => {
  assert.deepEqual(durationPresets(28800), [3600, 7200, 14400, 28800]);
  assert.deepEqual(durationPresets(14400), [3600, 7200, 14400]);
  assert.deepEqual(durationPresets(3600), [3600]);
  assert.deepEqual(durationPresets(2592000), [3600, 7200, 14400, 28800]);
});

test("FR-POL-09: a custom duration is whole minutes from 15 minutes to the maximum", () => {
  assert.equal(customDurationProblem("15", 3600), null);
  assert.equal(customDurationProblem(" 60 ", 3600), null);
  assert.equal(customDurationProblem("43200", 2592000), null);
  assert.equal(customDurationProblem("14", 3600), "requestAccess.duration.outOfRange");
  assert.equal(customDurationProblem("61", 3600), "requestAccess.duration.outOfRange");
  assert.equal(customDurationProblem("43201", 2592000), "requestAccess.duration.outOfRange");
  assert.equal(customDurationProblem("0", 3600), "requestAccess.duration.outOfRange");
  for (const bad of ["", "abc", "1.5", "-20", "1e2", "30 min"]) {
    assert.equal(customDurationProblem(bad, 3600), "requestAccess.duration.wholeMinutes", bad);
  }
});

test("FR-POL-09: the justification check matches the IF-6 pattern and length", () => {
  const samples = [
    "Month-end close (ticket FIN-2211).",
    "line one\nline two",
    "x",
    " x ",
    "Účetní závěrka",
    "",
    " ",
    " ",
    " \n ",
    "\n",
    "tab\there",
    "carriage\rreturn",
    "bell\u0007",
    "next line\u0085",
    "delete\u007f",
    "emoji 👍",
    "  a",
  ];
  for (const s of samples) {
    assert.equal(justificationProblem(s) === null, pattern.test(s), JSON.stringify(s));
  }
  assert.equal(justificationProblem(""), "requestAccess.justification.required");
  assert.equal(justificationProblem("  \n"), "requestAccess.justification.required");
  assert.equal(justificationProblem("a\tb"), "requestAccess.justification.control");
  assert.equal(justificationProblem("a".repeat(1000)), null);
  assert.equal(justificationProblem("a".repeat(1001)), "requestAccess.justification.tooLong");
  // Characters are code points, as JSON Schema counts them.
  assert.equal(characterCount("👍".repeat(1000)), 1000);
  assert.equal(justificationProblem("👍".repeat(1000)), null);
});

test("durations show as hours and minutes", () => {
  assert.deepEqual(durationLabel(900), { key: "duration.minutes", params: { hours: 0, minutes: 15 } });
  assert.deepEqual(durationLabel(7200), { key: "duration.hours", params: { hours: 2, minutes: 0 } });
  assert.deepEqual(durationLabel(5400), { key: "duration.hoursMinutes", params: { hours: 1, minutes: 30 } });
  assert.deepEqual(durationLabel(2592000), { key: "duration.hours", params: { hours: 720, minutes: 0 } });
});

test("FR-POL-09: every refusal of request creation has its own message", () => {
  const codes = ["not_found", "access_active", "request_pending", "access_allowed", "duration_out_of_range", "validation_failed"];
  const keys = codes.map(refusalMessage);
  assert.equal(new Set(keys).size, codes.length);
  for (const key of keys) assert.ok(key in catalogs.en, key);
  assert.equal(refusalMessage("rate_limited"), "error.rateLimited");
  assert.equal(refusalMessage("something_else"), "requestAccess.refusal.other");
  assert.equal(refusalMessage(undefined), "requestAccess.refusal.other");
});

test("FR-POL-09: a cancel of a request that is no longer pending or unknown has its own message", () => {
  assert.equal(cancelRefusalMessage("request_not_pending", 409), "requests.cancel.notPending");
  assert.equal(cancelRefusalMessage("not_found", 404), "requests.cancel.notFound");
  assert.equal(cancelRefusalMessage(undefined, 404), "requests.cancel.notFound");
  assert.equal(cancelRefusalMessage(undefined, 503), "requests.cancel.failed");
});

test("FR-POL-09 FR-UI-01: every request and grant status has a catalog entry", () => {
  for (const s of ["pending", "approved", "rejected", "cancelled", "expired"] as const) assert.ok(statusKey(s) in catalogs.en, s);
  for (const s of ["active", "expired", "revoked"] as const) assert.ok(grantKey(s) in catalogs.en, s);
});
