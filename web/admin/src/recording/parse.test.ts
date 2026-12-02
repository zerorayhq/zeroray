// FR-REC-04: the admin UI player reads the IF-10 recording samples.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { formatDuration, frameAt, parseInstructions, parseRecording, RecordingFormatError } from "./parse.ts";

const dir = fileURLToPath(new URL("../../../../api/spec/testdata/recording/", import.meta.url));

for (const name of ["ssh-sample.guac", "vnc-sample.guac"]) {
  test(`FR-REC-04: parses ${name}`, () => {
    const r = parseRecording(readFileSync(dir + name, "utf8"));
    assert.ok(r.header);
    assert.equal(r.header.format, "1");
    assert.ok(r.end);
    assert.ok(r.frames.length > 10);
    for (let i = 1; i < r.frames.length; i++) assert.ok((r.frames[i]?.offset ?? 0) >= (r.frames[i - 1]?.offset ?? 0));
    assert.equal(r.duration, r.frames.at(-1)?.offset);
    assert.ok(r.frames.every((f) => f.instructions.at(-1)?.[0] === "sync"));
  });
}

test("lengths count code points", () => {
  assert.deepEqual(parseInstructions("4.name,3.äöü;4.sync,1.5;"), [["name", "äöü"], ["sync", "5"]]);
  assert.throws(() => parseInstructions("4.name,9.x;"), RecordingFormatError);
});

test("frameAt and formatDuration", () => {
  const frames = [{ offset: 0, instructions: [] }, { offset: 100, instructions: [] }, { offset: 250, instructions: [] }];
  assert.equal(frameAt(frames, -1), -1);
  assert.equal(frameAt(frames, 0), 0);
  assert.equal(frameAt(frames, 249), 1);
  assert.equal(frameAt(frames, 1000), 2);
  assert.equal(formatDuration(61_000), "1:01");
  assert.equal(formatDuration(3_661_000), "1:01:01");
});
