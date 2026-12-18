// The ownership marker is shown, and never sent in part (FR-ADM-03,
// ADR-0085 decision 8, contract change #311).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { managedBy } from "./managed.ts";

const marker = { tool: "kubernetes-operator", id: "prod-cluster/apps/Application/wiki" };

test("FR-ADM-03: managedBy reads the marker and ignores anything else", () => {
  assert.deepEqual(managedBy({ managed_by: marker }), marker);
  assert.deepEqual(managedBy({ managed_by: { tool: "opentofu" } }), { tool: "opentofu" });
  assert.equal(managedBy({ name: "x" }), undefined);
  assert.equal(managedBy({ managed_by: null }), undefined);
  assert.equal(managedBy({ managed_by: { id: "x" } }), undefined);
  assert.equal(managedBy(null), undefined);
});

test("FR-ADM-03: no form field writes the marker, so no patch can carry a partial one", () => {
  const sources = ["defs.tsx", "../pages/PolicyPage.tsx"].map((f) => readFileSync(new URL(f, import.meta.url), "utf8"));
  for (const source of sources) {
    assert.doesNotMatch(source, /path:\s*"managed_by/);
    assert.doesNotMatch(source, /\bmanaged_by\s*:/);
  }
});
