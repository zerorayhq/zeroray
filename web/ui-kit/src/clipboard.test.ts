// The copy buttons report whether the value reached the clipboard
// (FR-CON-02: the enrollment CA pin is copied with the token).
import { test } from "node:test";
import assert from "node:assert/strict";
import { copyText } from "./clipboard.ts";

test("FR-CON-02: copyText writes the text and reports success", async () => {
  const written: string[] = [];
  assert.equal(await copyText("A=b", { writeText: async (t) => void written.push(t) }), true);
  assert.deepEqual(written, ["A=b"]);
});

test("FR-CON-02: copyText reports failure when the clipboard refuses or is missing", async () => {
  assert.equal(await copyText("A=b", { writeText: () => Promise.reject(new Error("denied")) }), false);
  assert.equal(await copyText("A=b", undefined), false);
});
