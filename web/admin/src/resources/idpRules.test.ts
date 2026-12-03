// Identity provider form rules for access request decisions (FR-ADM-05,
// priority L, ADR-0069 decision 5).
import { test } from "node:test";
import assert from "node:assert/strict";
import { entraScopesOk, personIdClaimApplies } from "./idpRules.ts";

test("FR-ADM-05: an Entra ID provider without the profile scope is blocked before save", () => {
  assert.equal(entraScopesOk({ type: "entra", scopes: "openid\nemail" }), false);
  assert.equal(entraScopesOk({ type: "entra", scopes: "" }), false);
  assert.equal(entraScopesOk({ type: "entra", scopes: "openid\n profile \nemail" }), true);
  assert.equal(entraScopesOk({ type: "keycloak", scopes: "openid" }), true);
});

test("FR-ADM-05: the person identifier claim is offered only for Keycloak", () => {
  assert.equal(personIdClaimApplies({ type: "keycloak" }), true);
  assert.equal(personIdClaimApplies({ type: "entra" }), false);
});
