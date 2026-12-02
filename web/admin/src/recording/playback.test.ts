// FR-REC-04: the player composites the display at a bounded rate, so seeking
// through a long recording does not freeze the browser, and always shows
// the frame it stops at.
import { test } from "node:test";
import assert from "node:assert/strict";
import { applyFrames, PRESENT_INTERVAL_MS } from "./playback.ts";
import type { Frame } from "./parse.ts";

function frames(n: number): Frame[] {
  return Array.from({ length: n }, (_, i) => ({ offset: i, instructions: [["sync", String(i)]] }));
}

test("FR-REC-04: many empty frames are presented once, after the last", async () => {
  let presents = 0;
  let last = -1;
  const n = await applyFrames(frames(10_000), -1, 9_999, { apply: () => {}, present: () => presents++ }, (i) => (last = i), () => 0);
  assert.equal(presents, 1);
  assert.equal(n, 1);
  assert.equal(last, 9_999);
});

test("FR-REC-04: presents are spaced by apply time and their own cost", async () => {
  let clock = 0;
  let presents = 0;
  // Each frame takes 1 ms to apply; each present 10 ms.
  const target = {
    apply: () => {
      clock += 1;
    },
    present: () => {
      presents++;
      clock += 10;
    },
  };
  await applyFrames(frames(1_000), -1, 999, target, () => {}, () => clock);
  // max(16, 4 x 10) = 40 ms of apply time between presents, plus the last.
  assert.ok(presents >= 1_000 / 41 && presents <= 1_000 / 40 + 2, `presents ${presents}`);
  assert.ok(PRESENT_INTERVAL_MS === 16);
});

test("FR-REC-04: a single frame step presents at once", async () => {
  let presents = 0;
  await applyFrames(frames(10), 4, 5, { apply: () => {}, present: () => presents++ }, () => {}, () => 0);
  assert.equal(presents, 1);
  await applyFrames(frames(10), 5, 5, { apply: () => {}, present: () => presents++ }, () => {}, () => 0);
  assert.equal(presents, 1);
});
