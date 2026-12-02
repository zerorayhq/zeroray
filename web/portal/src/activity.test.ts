// Session panel record of the applications opened in this portal session
// (section 10 WS8: the session panel shows the applications in use).
import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { activities, clearActivity, isLive, recordLaunch, setActivityStorage, setLive, type StorageLike } from "./activity.ts";

let data: Map<string, string>;
const memory: StorageLike = {
  getItem: (k) => data.get(k) ?? null,
  setItem: (k, v) => void data.set(k, v),
  removeItem: (k) => void data.delete(k),
};

beforeEach(() => {
  data = new Map();
  setActivityStorage(memory);
});

test("FR-IDN-06: launches are listed newest first, once per application", () => {
  recordLaunch("s1", { applicationId: "a", name: "CRM", kind: "http" }, new Date("2026-11-24T10:00:00Z"));
  recordLaunch("s1", { applicationId: "b", name: "Bastion", kind: "ssh" }, new Date("2026-11-24T10:05:00Z"));
  recordLaunch("s1", { applicationId: "a", name: "CRM", kind: "http" }, new Date("2026-11-24T10:10:00Z"));
  assert.deepEqual(
    activities("s1").map((a) => [a.applicationId, a.openedAt]),
    [
      ["a", "2026-11-24T10:10:00.000Z"],
      ["b", "2026-11-24T10:05:00.000Z"],
    ],
  );
});

test("FR-IDN-06: the record belongs to one portal session and logout clears it", () => {
  recordLaunch("s1", { applicationId: "a", name: "CRM", kind: "http" });
  assert.deepEqual(activities("s2"), []);
  setLive("a", true);
  clearActivity();
  assert.deepEqual(activities("s1"), []);
  assert.equal(isLive("a"), false);
});

test("FR-IDN-06: only the application ID, name, kind and time are stored", () => {
  recordLaunch("s1", { applicationId: "a", name: "CRM", kind: "rdp" });
  const stored = JSON.parse(data.get("zeroray.activity") ?? "{}");
  assert.deepEqual(Object.keys(stored.items[0]).sort(), ["applicationId", "kind", "name", "openedAt"]);
});

test("FR-IDN-06: damaged or blocked storage yields an empty list", () => {
  data.set("zeroray.activity", "{not json");
  assert.deepEqual(activities("s1"), []);
  data.set("zeroray.activity", JSON.stringify({ session: "s1", items: [{ applicationId: 1 }] }));
  assert.deepEqual(activities("s1"), []);
  setActivityStorage({
    getItem: () => {
      throw new Error("blocked");
    },
    setItem: () => {
      throw new Error("blocked");
    },
    removeItem: () => {},
  });
  recordLaunch("s1", { applicationId: "a", name: "CRM", kind: "http" });
  assert.deepEqual(activities("s1"), []);
});

test("FR-IDN-06: open remote sessions are marked live", () => {
  setLive("b", true);
  assert.equal(isLive("b"), true);
  setLive("b", false);
  assert.equal(isLive("b"), false);
});
