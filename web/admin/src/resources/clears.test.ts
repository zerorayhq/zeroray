// A merge patch that clears a field with null is recognized, so the form
// can ask before it removes something with side effects (FR-ADM-01,
// issue #190, ADR-0075).
import { test } from "node:test";
import assert from "node:assert/strict";
import { clears, replaces } from "./clears.ts";

test("FR-ADM-01: null at the path or at a parent clears the field", () => {
  assert.equal(clears({ admin_client: null }, "admin_client.client_id"), true);
  assert.equal(clears({ admin_client: { client_id: null } }, "admin_client.client_id"), true);
  assert.equal(clears({ description: null }, "description"), true);
});

test("FR-ADM-01: an absent member or a new value does not clear the field", () => {
  assert.equal(clears({ display_name: "x" }, "admin_client.client_id"), false);
  assert.equal(clears({ admin_client: { client_id: "new" } }, "admin_client.client_id"), false);
  assert.equal(clears({ admin_client: { client_secret: "s" } }, "admin_client.client_id"), false);
  assert.equal(clears(undefined, "description"), false);
});

test("FR-ADM-01: a new value replaces a field that had one", () => {
  assert.equal(replaces({ admin_client: { client_id: "new", client_secret: "s" } }, "admin_client.client_id", "old"), true);
  assert.equal(replaces({ admin_client: { client_id: "new", client_secret: "s" } }, "admin_client.client_id", ""), false);
  assert.equal(replaces({ admin_client: { client_secret: "s" } }, "admin_client.client_id", "old"), false);
  assert.equal(replaces({ admin_client: null }, "admin_client.client_id", "old"), false);
});
