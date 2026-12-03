// FR-REC-04, FR-AUD-01 (issue #49): audit events link to the matching
// recording, at the moment of the event when it falls within the recording.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { auditDuringRecordingHref, listHref, offsetSeconds, parseOffsetParam, recordingAt, recordingHref, recordingIdOf, sessionIdOf } from "./links.ts";

const examples = fileURLToPath(new URL("../../../../api/schema/examples/audit-event/", import.meta.url));
const example = (name: string) => JSON.parse(readFileSync(examples + name, "utf8")) as Record<string, unknown>;

test("FR-REC-04: recording events name their recording in details.recording_id", () => {
  assert.equal(recordingIdOf(example("04-access-recording-start.json")), "0193a6f1-1000-7000-8000-0000000000e1");
  assert.equal(recordingIdOf(example("05-access-recording-end.json")), "0193a6f1-1000-7000-8000-0000000000e1");
});

test("FR-REC-04: admin.replay names its recording as the target", () => {
  assert.equal(recordingIdOf(example("10-admin-replay.json")), "0193a6f1-1000-7000-8000-0000000000e1");
  assert.equal(sessionIdOf(example("10-admin-replay.json")), null);
});

test("FR-REC-04: other access events link through their session", () => {
  const e = example("03-access-session-start.json");
  assert.equal(recordingIdOf(e), null);
  assert.equal(sessionIdOf(e), "0193a6f0-0000-7000-8000-00000000d001");
  assert.equal(recordingIdOf({ target: { type: "application", id: "0193a6f0-0000-7000-8000-00000000a002" } }), null);
  assert.equal(recordingIdOf({ details: { recording_id: "not-a-uuid" } }), null);
});

test("FR-REC-04: the offset of an event within a recording, in whole seconds", () => {
  const r = { started_at: "2026-11-23T10:01:00.250Z", ended_at: "2026-11-23T10:21:00.500Z" };
  assert.equal(offsetSeconds("2026-11-23T10:01:00.250Z", r), 0);
  assert.equal(offsetSeconds("2026-11-23T10:02:31.000Z", r), 90);
  assert.equal(offsetSeconds("2026-11-23T10:00:59Z", r), null);
  assert.equal(offsetSeconds("2026-11-23T10:21:01Z", r), null);
  assert.equal(offsetSeconds("2026-11-23T12:00:00Z", { started_at: r.started_at, ended_at: null }), 7139);
  assert.equal(offsetSeconds("garbage", r), null);
});

test("FR-REC-04: of a session's recordings, the one running at the event time is chosen", () => {
  const a = { id: "a", started_at: "2026-11-23T09:00:00Z", ended_at: "2026-11-23T09:30:00Z" };
  const b = { id: "b", started_at: "2026-11-23T10:00:00Z", ended_at: "2026-11-23T10:30:00Z" };
  assert.equal(recordingAt("2026-11-23T10:05:00Z", [a, b])?.id, "b");
  assert.equal(recordingAt("2026-11-23T09:45:00Z", [a, b]), null);
  // Overlapping candidates are ambiguous: the list is shown instead.
  assert.equal(recordingAt("2026-11-23T09:10:00Z", [a, { ...a, id: "c" }]), null);
});

test("FR-REC-04: links into the player and the filtered lists", () => {
  assert.equal(recordingHref("r1", 30), "/recordings/r1?t=30");
  assert.equal(recordingHref("r1", 0), "/recordings/r1");
  assert.equal(recordingHref("r1", null), "/recordings/r1");
  assert.equal(listHref("/recordings", { session_id: "s1", user_id: "", to: null }), "/recordings?session_id=s1");
  assert.equal(listHref("/recordings", {}), "/recordings");
  assert.equal(
    auditDuringRecordingHref({ id: "r", session_id: "s", started_at: "2026-11-23T09:00:00Z", ended_at: "2026-11-23T09:42:10Z" }),
    "/audit-events?session_id=s&from=2026-11-23T09%3A00%3A00Z&to=2026-11-23T09%3A42%3A11Z",
  );
  assert.equal(auditDuringRecordingHref({ id: "r", session_id: "s", started_at: "2026-11-23T09:00:00Z", ended_at: null }), "/audit-events?session_id=s&from=2026-11-23T09%3A00%3A00Z");
});

test("FR-REC-04: the ?t= parameter is seconds, invalid values are ignored", () => {
  assert.equal(parseOffsetParam("30"), 30000);
  assert.equal(parseOffsetParam("1.5"), 1500);
  assert.equal(parseOffsetParam(null), null);
  assert.equal(parseOffsetParam(""), null);
  assert.equal(parseOffsetParam("-3"), null);
  assert.equal(parseOffsetParam("abc"), null);
});
