// FR-REC-04, FR-ADM-01 (issue #49): list filters are kept in the URL, so a
// filtered list (for example the recordings of one session) can be linked to.
import { test } from "node:test";
import assert from "node:assert/strict";
import { apiQuery, clearedFilters, filterQueryString, filtersFromQuery, hasActiveFilters, invalidFilters } from "./listQuery.ts";

const filters = [
  { param: "application_id", kind: "ref" as const },
  { param: "user_id", kind: "id" as const },
  { param: "session_id", kind: "id" as const },
  { param: "from", kind: "datetime" as const },
  { param: "active", kind: "select" as const, initial: "true" },
];
const uuid = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a70";

test("FR-REC-04: filter values come from the URL, with initial values as the default", () => {
  const v = filtersFromQuery(filters, new URLSearchParams(`session_id=${uuid}&from=2026-11-23T09:00:00Z`));
  assert.deepEqual(v, { application_id: "", user_id: "", session_id: uuid, from: "2026-11-23T09:00:00Z", active: "true" });
  assert.equal(filtersFromQuery(filters, new URLSearchParams("active=")).active, "");
});

test("FR-REC-04: the URL holds only values that differ from the default and round-trips", () => {
  const v = { application_id: "", user_id: uuid, session_id: "", from: "2026-11-23T09:00:00Z", active: "true" };
  const qs = filterQueryString(filters, v);
  assert.equal(qs, `?user_id=${uuid}&from=2026-11-23T09%3A00%3A00Z`);
  assert.deepEqual(filtersFromQuery(filters, new URLSearchParams(qs)), v);
  // A cleared default is written as an empty parameter.
  assert.equal(filterQueryString(filters, { ...clearedFilters(filters), active: "" }), "?active=");
  assert.equal(filterQueryString(filters, clearedFilters(filters)), "");
});

test("FR-REC-04: the API query leaves empty filters out", () => {
  assert.deepEqual(apiQuery(filters, { user_id: uuid, session_id: "", active: "true" }), { user_id: uuid, active: "true" });
  assert.deepEqual(apiQuery(undefined, { user_id: uuid }), {});
});

test("FR-REC-04: active filters and ID validation", () => {
  assert.equal(hasActiveFilters(filters, { user_id: "" }), false);
  assert.equal(hasActiveFilters(filters, { user_id: uuid }), true);
  assert.deepEqual(invalidFilters(filters, { user_id: "alice", session_id: uuid, application_id: "x" }), ["user_id"]);
  assert.deepEqual(invalidFilters(filters, { user_id: ` ${uuid} ` }), []);
});

test("FR-REC-04: time filters from a hand-edited link are checked before the request", () => {
  assert.deepEqual(invalidFilters(filters, { from: "2026-11-23T09:00:00Z" }), []);
  assert.deepEqual(invalidFilters(filters, { from: "2026-11-23T09:00:00.250+01:00" }), []);
  assert.deepEqual(invalidFilters(filters, { from: "yesterday" }), ["from"]);
  assert.deepEqual(invalidFilters(filters, { from: "2026-11-23T09:00" }), ["from"]);
  assert.deepEqual(invalidFilters(filters, { from: "2026-13-45T99:00:00Z" }), ["from"]);
  const fromUrl = filtersFromQuery(filters, new URLSearchParams("session_id=stale&from=2026-11-23"));
  assert.deepEqual(invalidFilters(filters, fromUrl), ["session_id", "from"]);
});
