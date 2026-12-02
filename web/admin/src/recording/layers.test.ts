// FR-REC-04: the admin UI player composites the Guacamole layer tree, so a
// terminal (SSH, telnet) recording, which guacd draws on layers 1 and up,
// replays visibly (#185).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { LayerTree, MAX_DEPTH, MAX_LAYERS } from "./layers.ts";
import { parseInstructions } from "./parse.ts";

/** Feeds the layer instructions of a stream into a tree and tracks sizes. */
function replayLayers(text: string) {
  const tree = new LayerTree();
  const sizes = new Map<number, [number, number]>([[0, [1024, 768]]]);
  const drawn = new Set<number>();
  for (const ins of parseInstructions(text)) {
    const n = (i: number) => Number(ins[i] ?? 0);
    switch (ins[0]) {
      case "size":
        sizes.set(n(1), [n(2), n(3)]);
        tree.touch(n(1));
        break;
      case "move":
        tree.move(n(1), n(2), n(3), n(4), n(5));
        break;
      case "shade":
        tree.shade(n(1), n(2));
        break;
      case "dispose":
        tree.dispose(n(1));
        break;
      case "img":
        drawn.add(n(3));
        break;
    }
  }
  return { tree, drawn, size: (id: number): [number, number] => sizes.get(id) ?? [0, 0] };
}

// A real guacd SSH terminal stream (test target, no credentials): the
// terminal sits on layer 1 with the text on layer 2 and the scroll bar on
// layers 3 and 4; every image goes to layer 1 or a buffer, none to layer 0.
test("FR-REC-04: guacd terminal layers are painted onto the display", () => {
  const text = readFileSync(new URL("./testdata/ssh-guacd-terminal.guac", import.meta.url), "utf8");
  const { tree, drawn, size } = replayLayers(text);
  assert.ok(drawn.has(1));
  assert.ok(!drawn.has(0));
  const steps = tree.paintOrder(size);
  assert.deepEqual(
    steps.map((s) => [s.layer, s.x, s.y, s.alpha]),
    [
      [1, 0, 0, 1],
      [2, 0, 0, 1],
      [3, 1008, 0, 1],
      [4, 1010, 2, 1],
    ],
  );
  assert.deepEqual(steps[0]?.clip, { x: 0, y: 0, w: 1000, h: 760 });
  assert.deepEqual(steps[3]?.clip, { x: 1010, y: 2, w: 12, h: 764 });
});

test("FR-REC-04: new layers start on layer 0, opaque, in creation order", () => {
  const t = new LayerTree();
  t.touch(2);
  t.touch(1);
  t.touch(-1);
  const size = (): [number, number] => [10, 10];
  assert.deepEqual(
    t.paintOrder(size).map((s) => s.layer),
    [2, 1],
  );
});

test("FR-REC-04: z order, opacity, offsets and clipping follow the tree", () => {
  const t = new LayerTree();
  const sizes: Record<number, [number, number]> = { 0: [100, 100], 1: [50, 50], 2: [50, 50], 3: [40, 40] };
  t.move(1, 0, 10, 10, 2);
  t.move(2, 0, 0, 0, 1);
  t.move(3, 1, 30, 30, 0);
  t.shade(1, 51);
  t.shade(3, 127.5);
  const steps = t.paintOrder((id) => sizes[id] ?? [0, 0]);
  assert.deepEqual(
    steps.map((s) => s.layer),
    [2, 1, 3],
  );
  const s3 = steps[2];
  assert.equal(s3?.x, 40);
  assert.equal(s3?.y, 40);
  assert.ok(Math.abs((s3?.alpha ?? 0) - 0.1) < 1e-9);
  // Layer 3 is clipped to its parent's bounds (10..60).
  assert.deepEqual(s3?.clip, { x: 40, y: 40, w: 20, h: 20 });
});

test("FR-REC-04: hidden, disposed and cyclic layers are not painted", () => {
  const t = new LayerTree();
  const size = (): [number, number] => [10, 10];
  t.move(1, 0, 0, 0, 0);
  t.move(2, 1, 0, 0, 0);
  t.move(1, 2, 0, 0, 0); // would make layer 1 its own ancestor: ignored
  assert.equal(t.placement(1)?.parent, 0);
  t.shade(1, 0);
  assert.deepEqual(t.paintOrder(size), []);
  t.shade(1, 255);
  assert.equal(t.paintOrder(size).length, 2);
  // As in the Guacamole client, disposing a layer detaches its children:
  // they keep their state, are not painted, and show again once moved.
  t.dispose(1);
  assert.equal(t.placement(1), undefined);
  assert.equal(t.placement(2)?.parent, -1);
  assert.deepEqual(t.paintOrder(size), []);
  t.move(2, 0, 0, 0, 0);
  assert.deepEqual(
    t.paintOrder(size).map((s) => s.layer),
    [2],
  );
  t.move(-1, 0, 0, 0, 0);
  t.shade(0, 0);
  assert.equal(t.paintOrder(size).length, 1);
  assert.equal(t.exceeded, false);
});

test("FR-REC-04: a re-parented layer paints after its new siblings of equal z", () => {
  const t = new LayerTree();
  const size = (): [number, number] => [10, 10];
  t.touch(1);
  t.touch(2);
  t.touch(3);
  t.move(3, 2, 0, 0, 0);
  t.move(1, 0, 0, 0, 0);
  assert.deepEqual(
    t.paintOrder(size).map((s) => s.layer),
    [2, 3, 1],
  );
});

// A crafted recording (section 8) must not exhaust the stack, memory or
// time of the auditor's browser: deep chains, wide trees and repeated
// disposal stay within the limits and are flagged.
test("FR-REC-04: crafted layer trees stay within limits", () => {
  const size = (): [number, number] => [100, 100];
  const start = performance.now();

  const deep = new LayerTree();
  for (let i = 1; i <= 10_000; i++) deep.move(i, i - 1, 0, 0, 0);
  assert.ok(deep.exceeded);
  const steps = deep.paintOrder(size);
  assert.ok(steps.length <= MAX_LAYERS);
  const depth = (id: number) => {
    let d = 0;
    for (let p = id; p > 0; p = deep.placement(p)?.parent ?? 0) d++;
    return d;
  };
  assert.equal(Math.max(...steps.map((s) => depth(s.layer))), MAX_DEPTH);
  for (let i = 1; i <= 10_000; i++) deep.dispose(i);
  assert.deepEqual(deep.paintOrder(size), []);

  const wide = new LayerTree();
  for (let i = 1; i <= 100_000; i++) wide.move(i, 0, i % 7, 0, i % 3);
  assert.ok(wide.exceeded);
  assert.equal(wide.paintOrder(size).length, MAX_LAYERS);
  for (let i = 1; i <= 100_000; i++) wide.dispose(i);
  assert.deepEqual(wide.paintOrder(size), []);

  const garbage = new LayerTree();
  garbage.move(Number.NaN, 0, 0, 0, 0);
  garbage.move(1, Number.NaN, 0, 0, 0);
  garbage.move(2, 0, Number.NaN, Infinity, Number.NaN);
  garbage.shade(3, Number.NaN);
  // NaN indexes are ignored, NaN or infinite positions become 0 and a NaN
  // opacity hides the layer.
  assert.deepEqual(
    garbage.paintOrder(size).map((s) => [s.layer, s.x, s.y, s.alpha]),
    [[2, 0, 0, 1]],
  );

  assert.ok(performance.now() - start < 2000, "limits enforced in time");
});
