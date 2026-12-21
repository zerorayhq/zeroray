// The ownership marker is shown, and never sent in part (FR-ADM-03,
// ADR-0085 decision 8, contract change #311).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { managedBy, managedSource } from "./managed.ts";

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

test("FR-ADM-08: managedSource reads the Kubernetes operator's and the OpenTofu provider's references", () => {
  assert.deepEqual(managedSource(marker), {
    tool: "kubernetes-operator",
    instance: "prod-cluster",
    namespace: "apps",
    kind: "Application",
    name: "wiki",
  });
  assert.deepEqual(managedSource({ tool: "kubernetes-operator", id: "prod-1a2b//ClusterAccessPolicy/operations" }), {
    tool: "kubernetes-operator",
    instance: "prod-1a2b",
    namespace: "",
    kind: "ClusterAccessPolicy",
    name: "operations",
  });
  assert.deepEqual(managedSource({ tool: "opentofu", id: "infra-prod" }), { tool: "opentofu", configuration: "infra-prod" });
  assert.equal(managedSource({ tool: "kubernetes-operator", id: "not/a/reference" }), undefined);
  assert.equal(managedSource({ tool: "kubernetes-operator" }), undefined);
  assert.equal(managedSource({ tool: "other-tool", id: "a/b/c/d" }), undefined);
  assert.equal(managedSource(undefined), undefined);
});
