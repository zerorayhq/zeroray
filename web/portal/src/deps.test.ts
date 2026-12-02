// The portal builds @zeroray/remote-client (WS6) from source and resolves
// its guacamole-common-js from this package (vite.config.ts dedupe), so the
// pinned versions must match (FR-ACC-03).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

function manifest(path: string): { dependencies?: Record<string, string>; devDependencies?: Record<string, string> } {
  return JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
}

test("FR-ACC-03: guacamole-common-js and its types are pinned like in @zeroray/remote-client", () => {
  const portal = manifest("../package.json");
  const client = manifest("../../remote-client/package.json");
  assert.equal(portal.dependencies?.["guacamole-common-js"], client.dependencies?.["guacamole-common-js"]);
  assert.equal(portal.devDependencies?.["@types/guacamole-common-js"], client.devDependencies?.["@types/guacamole-common-js"]);
});
