// The editor's validation agrees with api/schema/policy.json on every
// example: valid examples pass and round-trip unchanged, invalid ones are
// blocked (WS7 acceptance criteria, FR-POL-06).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { at, children, emptyDocument, newNode, nodeType, references, ruleTypes, setAt, validateDocument, type NodeType } from "./model.ts";

const dir = fileURLToPath(new URL("../../../../api/schema/examples/policy/", import.meta.url));
const examples = readdirSync(dir).filter((f) => f.endsWith(".json"));
// Examples with the temporary_access rule (priority L, ADR-0069 decision 10).
const tempDir = `${dir}temporary-access/`;
const tempExamples = readdirSync(tempDir).filter((f) => f.endsWith(".json"));

test("FR-POL-06: every valid example policy passes and round-trips", () => {
  const valid = examples.filter((f) => !f.startsWith("invalid-"));
  assert.ok(valid.length >= 10);
  for (const f of valid) {
    const text = readFileSync(dir + f, "utf8");
    const doc = JSON.parse(text);
    assert.deepEqual(validateDocument(doc), [], f);
    assert.deepEqual(JSON.parse(JSON.stringify(doc)), JSON.parse(text), f);
  }
});

test("FR-POL-06: every invalid example policy is blocked", () => {
  const invalid = examples.filter((f) => f.startsWith("invalid-"));
  assert.ok(invalid.length >= 10);
  for (const f of invalid) {
    const doc = JSON.parse(readFileSync(dir + f, "utf8"));
    assert.notDeepEqual(validateDocument(doc), [], f);
  }
});

test("new nodes have the requested type", () => {
  const types: NodeType[] = ["all", "any", "not", "ref", ...ruleTypes.map((r) => `rule:${r}` as NodeType)];
  for (const t of types) assert.equal(nodeType(newNode(t)), t);
  // A new document starts with an empty group rule, which must be filled in before save.
  assert.deepEqual(validateDocument(emptyDocument()).map((i) => i.field), ["idp", "in"]);
});

test("a new MFA rule accepts TOTP and security-key logins (FR-IDN-04)", () => {
  // Keycloak reports amr otp for TOTP and hwk for WebAuthn; a default of only otp
  // would deny every security-key login (issue #66).
  assert.deepEqual(newNode("rule:mfa"), { rule: "mfa", methods: ["otp", "hwk"] });
  assert.deepEqual(validateDocument({ ...emptyDocument(), root: newNode("rule:mfa") }), []);
});

test("pointer helpers", () => {
  const doc = { schema: "zeroray.policy/v1", root: { all: [{ rule: "country", in: ["CZ"] }, { not: { ref: "x" } }] } };
  assert.deepEqual(at(doc, "/root/all/0/in"), ["CZ"]);
  const changed = setAt(doc, "/root/all/0/in", ["DE"]);
  assert.deepEqual(at(changed, "/root/all/0/in"), ["DE"]);
  assert.deepEqual(at(doc, "/root/all/0/in"), ["CZ"]);
  assert.deepEqual(children(doc.root, "/root"), ["/root/all/0", "/root/all/1"]);
  assert.deepEqual(references(doc).subPolicies, ["x"]);
});

test("date order and empty lists are reported", () => {
  const doc = { schema: "zeroray.policy/v1", root: { all: [{ rule: "date_range", from: "2026-12-31", to: "2026-12-01" }, { rule: "ip_range", in: [] }] } };
  const codes = validateDocument(doc).map((i) => i.code);
  assert.ok(codes.includes("dateOrder"));
  assert.ok(codes.includes("listEmpty"));
});

test("FR-POL-08: every valid temporary access example passes and round-trips", () => {
  const valid = tempExamples.filter((f) => !f.startsWith("invalid-"));
  assert.ok(valid.length >= 2);
  for (const f of valid) {
    const text = readFileSync(tempDir + f, "utf8");
    const doc = JSON.parse(text);
    assert.deepEqual(validateDocument(doc), [], f);
    assert.deepEqual(JSON.parse(JSON.stringify(doc)), JSON.parse(text), f);
  }
});

test("FR-POL-08: every invalid temporary access example is blocked", () => {
  const invalid = tempExamples.filter((f) => f.startsWith("invalid-"));
  assert.ok(invalid.length >= 2);
  for (const f of invalid) {
    const doc = JSON.parse(readFileSync(tempDir + f, "utf8"));
    assert.notDeepEqual(validateDocument(doc), [], f);
  }
});

test("FR-POL-08: temporary_access max_hours is optional, whole and from 1 to 720", () => {
  const doc = (rule: Record<string, unknown>) => ({ schema: "zeroray.policy/v1", root: rule });
  assert.deepEqual(newNode("rule:temporary_access"), { rule: "temporary_access" });
  assert.deepEqual(validateDocument(doc({ rule: "temporary_access" })), []);
  assert.deepEqual(validateDocument(doc({ rule: "temporary_access", max_hours: 1 })), []);
  assert.deepEqual(validateDocument(doc({ rule: "temporary_access", max_hours: 720 })), []);
  for (const bad of [0, 721, 2.5, "8"]) {
    assert.deepEqual(validateDocument(doc({ rule: "temporary_access", max_hours: bad })).map((i) => i.code), ["maxHours"], String(bad));
  }
  assert.deepEqual(validateDocument(doc({ rule: "temporary_access", approvers: [] })).map((i) => i.code), ["unknownKey"]);
});
