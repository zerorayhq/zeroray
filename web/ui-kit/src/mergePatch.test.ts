// JSON merge patch (RFC 7396) used for every PATCH and for the 412 merge
// prompt (WS7 acceptance criteria, FR-ADM-03).
import { test } from "node:test";
import assert from "node:assert/strict";
import { apply, deepEqual, diff, getPath, paths, setPath } from "./mergePatch.ts";

test("diff and apply round-trip nested changes, removals and arrays (FR-ADM-03)", () => {
  const before = { name: "a", claims: { email: "email", groups: "groups" }, scopes: ["openid"], gone: 1 };
  const after = { name: "b", claims: { email: "mail", groups: "groups" }, scopes: ["openid", "email"] };
  const patch = diff(before, after);
  assert.deepEqual(patch, { name: "b", claims: { email: "mail" }, scopes: ["openid", "email"], gone: null });
  assert.ok(deepEqual(apply(before, patch), after));
  assert.equal(diff(before, structuredClone(before)), undefined);
});

test("paths list the changed fields for the conflict table (412)", () => {
  assert.deepEqual(paths({ name: "x", claims: { email: "y" } }).sort(), ["claims.email", "name"]);
});

test("getPath and setPath work on dotted paths without mutating", () => {
  const o = { a: { b: 1 } };
  const n = setPath(o, "a.c", 2);
  assert.deepEqual(n, { a: { b: 1, c: 2 } });
  assert.deepEqual(o, { a: { b: 1 } });
  assert.equal(getPath(n, "a.c"), 2);
  assert.equal(getPath(n, "x.y"), undefined);
});
