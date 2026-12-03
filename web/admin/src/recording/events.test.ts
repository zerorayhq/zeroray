// FR-REC-04 (issue #49): the player derives jump targets from the IF-10
// recording stream: start and end, display resizes, idle periods, input
// bursts, clipboard and file streams and errors, and skips idle periods.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseRecording, type Frame, type ParsedRecording } from "./parse.ts";
import { currentEventIndex, deriveEvents, idleSkipTarget, IDLE_LEAD_MS, MAX_EVENTS, nextEvent, previousEvent } from "./events.ts";

const dir = fileURLToPath(new URL("../../../../api/spec/testdata/recording/", import.meta.url));

function rec(frames: [number, string[][]][], end: string | null = "user_disconnect"): ParsedRecording {
  const fs: Frame[] = frames.map(([offset, ins]) => ({ offset, instructions: [...ins, ["sync", String(offset)]] }));
  return { header: null, end: end ? { reason: end, endedAt: "" } : null, frames: fs, duration: fs.at(-1)?.offset ?? 0 };
}

test("FR-REC-04: events of the SSH sample start and end the timeline and show the typing", () => {
  const r = parseRecording(readFileSync(dir + "ssh-sample.guac", "utf8"));
  const { events: ev, shortened } = deriveEvents(r);
  assert.equal(shortened, false);
  assert.equal(ev[0]?.kind, "start");
  assert.equal(ev.at(-1)?.kind, "end");
  assert.equal(ev.at(-1)?.offset, r.duration);
  assert.equal(ev.at(-1)?.detail, "user_disconnect");
  assert.ok(ev.some((e) => e.kind === "typing"));
  // Offsets never decrease, so the list reads in time order.
  for (let i = 1; i < ev.length; i++) assert.ok((ev[i]?.offset ?? 0) >= (ev[i - 1]?.offset ?? 0));
  // The initial size is not a resize.
  assert.ok(!ev.some((e) => e.kind === "resize"));
});

test("FR-REC-04: events of the VNC sample include mouse clicks", () => {
  const ev = deriveEvents(parseRecording(readFileSync(dir + "vnc-sample.guac", "utf8"))).events;
  assert.ok(ev.some((e) => e.kind === "click"));
  assert.equal(ev.at(-1)?.detail, "target_closed");
});

test("FR-REC-04: resizes, clipboard, file streams and errors become events, typed keys are never shown", () => {
  const ev = deriveEvents(
    rec([
      [0, [["size", "0", "1024", "768"], ["size", "1", "64", "64"]]],
      [1000, [["key", "112", "1"], ["key", "112", "0"]]],
      [1500, [["key", "97", "1"]]],
      [5000, [["key", "115", "1"]]],
      [6000, [["size", "0", "1280", "800"]]],
      [7000, [["clipboard", "2", "text/plain"], ["blob", "2", "aGk="], ["end", "2"]]],
      [8000, [["file", "3", "application/pdf", "report.pdf"]]],
      [9000, [["error", "Target unreachable", "519"]]],
    ]),
  ).events;
  assert.deepEqual(
    ev.map((e) => [e.offset, e.kind, e.detail ?? null]),
    [
      [0, "start", null],
      [1000, "typing", null],
      [5000, "typing", null],
      [6000, "resize", "1280×800"],
      [7000, "clipboard", null],
      [8000, "file", "report.pdf"],
      [9000, "error", "Target unreachable"],
      [9000, "end", "user_disconnect"],
    ],
  );
  for (const e of ev) assert.ok(!/112|97|115/.test(e.detail ?? ""));
});

test("FR-REC-04: a gap without screen changes or input is an idle period, also at the end", () => {
  const ev = deriveEvents(
    rec([
      [0, [["rect", "0", "0", "0", "10", "10"]]],
      [2000, [["cfill", "14", "0", "0", "0", "0", "255"]]],
      // Server syncs without drawing do not count as activity.
      [10000, []],
      [20000, [["cfill", "14", "0", "0", "0", "0", "255"]]],
      [45000, []],
    ], null),
  ).events;
  const idle = ev.filter((e) => e.kind === "idle");
  assert.deepEqual(idle.map((e) => [e.offset, e.duration]), [[2000, 18000], [20000, 25000]]);
  assert.equal(ev.at(-1)?.detail, undefined);
});

test("FR-REC-04: skip-idle jumps from inside an idle period to its end, after a short lead", () => {
  const ev = deriveEvents(rec([[0, [["rect", "0", "0", "0", "1", "1"]]], [30000, [["rect", "0", "0", "0", "1", "1"]]], [31000, [["rect", "0", "0", "0", "1", "1"]]]])).events;
  assert.equal(idleSkipTarget(ev, 500), null);
  assert.equal(idleSkipTarget(ev, IDLE_LEAD_MS + 1), 30000);
  assert.equal(idleSkipTarget(ev, 29999), 30000);
  assert.equal(idleSkipTarget(ev, 30000), null);
});

test("FR-REC-04: next and previous event move along the timeline", () => {
  const ev = deriveEvents(rec([[0, []], [3000, [["key", "1", "1"]]], [9000, [["key", "1", "1"]]], [12000, []]])).events;
  assert.equal(nextEvent(ev, 0)?.offset, 3000);
  assert.equal(nextEvent(ev, 3000)?.offset, 9000);
  assert.equal(nextEvent(ev, 12000), null);
  assert.equal(previousEvent(ev, 9000)?.offset, 3000);
  // Just after an event, "previous" skips it instead of sticking.
  assert.equal(previousEvent(ev, 3500)?.offset, 0);
  assert.equal(previousEvent(ev, 0), null);
  assert.equal(currentEventIndex(ev, 4000), 1);
  assert.equal(currentEventIndex(ev, -1), -1);
});

test("FR-REC-04: a long recording thins only input bursts, spread over the whole duration, and keeps every idle period", () => {
  const frames: [number, string[][]][] = [];
  // 1,500 typing bursts 3 s apart (4,500 s), then a 60 s idle period, then
  // a resize and more typing: the idle period and the resize come after the
  // point where a plain cut at 1,000 events would have stopped.
  for (let i = 0; i < 1500; i++) frames.push([i * 3000, i === 0 ? [["size", "0", "1024", "768"], ["key", "1", "1"]] : [["key", "1", "1"]]]);
  const afterCut = 1500 * 3000;
  frames.push([afterCut + 60_000, [["size", "0", "800", "600"], ["key", "1", "1"]]]);
  frames.push([afterCut + 63_000, [["key", "1", "1"]]]);
  const { events: ev, shortened } = deriveEvents(rec(frames));
  assert.equal(shortened, true);
  assert.ok(ev.length <= MAX_EVENTS);
  assert.equal(ev[0]?.kind, "start");
  assert.equal(ev.at(-1)?.kind, "end");
  const idle = ev.filter((e) => e.kind === "idle");
  assert.deepEqual(idle.map((e) => [e.offset, e.duration]), [[afterCut - 3000, 63_000]]);
  assert.ok(ev.some((e) => e.kind === "resize" && e.offset === afterCut + 60_000));
  // Bursts remain in the last tenth of the recording, not only at the start.
  const typing = ev.filter((e) => e.kind === "typing");
  assert.ok(typing.length > 900);
  assert.ok(typing.some((e) => e.offset > afterCut * 0.9));
  // Skip-idle and navigation still reach past the cut.
  assert.equal(idleSkipTarget(ev, afterCut + 10_000), afterCut + 60_000);
  assert.equal(nextEvent(ev, afterCut)?.offset, afterCut + 60_000);
  // Sorted by offset.
  for (let i = 1; i < ev.length; i++) assert.ok((ev[i]?.offset ?? 0) >= (ev[i - 1]?.offset ?? 0));
});
