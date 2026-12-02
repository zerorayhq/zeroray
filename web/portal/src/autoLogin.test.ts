// Automatic sign-in with the only identity provider (FR-IDN-01, FR-IDN-05, #146).
import assert from "node:assert/strict";
import { test } from "node:test";
import { autoLoginPauseMs, claimAutoLogin, resetAutoLogin, suppressAutoLogin, unsuppressAutoLogin, type StorageLike } from "./autoLogin.ts";

function memory(): StorageLike & { data: Map<string, string> } {
  const data = new Map<string, string>();
  return {
    data,
    getItem: (k) => data.get(k) ?? null,
    setItem: (k, v) => void data.set(k, v),
    removeItem: (k) => void data.delete(k),
  };
}

test("FR-IDN-05: the first visit redirects on its own", () => {
  assert.equal(claimAutoLogin(memory(), 1_000), true);
});

test("FR-IDN-05: a second visit within the pause shows the login page (no loop)", () => {
  const s = memory();
  assert.equal(claimAutoLogin(s, 1_000), true);
  assert.equal(claimAutoLogin(s, 1_000 + autoLoginPauseMs - 1), false);
  assert.equal(claimAutoLogin(s, 1_000 + autoLoginPauseMs), true);
});

test("FR-IDN-05: a session resets the pause, so the visit after logout redirects again", () => {
  const s = memory();
  assert.equal(claimAutoLogin(s, 1_000), true);
  resetAutoLogin(s);
  assert.equal(claimAutoLogin(s, 2_000), true);
});

test("FR-IDN-05: without working storage the page never redirects on its own", () => {
  assert.equal(claimAutoLogin(null, 1_000), false);
  const throwing: StorageLike = {
    getItem: () => {
      throw new Error("blocked");
    },
    setItem: () => {},
    removeItem: () => {},
  };
  assert.equal(claimAutoLogin(throwing, 1_000), false);
  const dropping: StorageLike = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
  assert.equal(claimAutoLogin(dropping, 1_000), false);
});

test("FR-IDN-05: a marker from the future (clock change) does not block forever", () => {
  const s = memory();
  s.setItem("zeroray.autoLogin", String(10 * autoLoginPauseMs));
  assert.equal(claimAutoLogin(s, 1_000), true);
});

test("FR-IDN-06: during logout the login page never starts a sign-in on its own", () => {
  const s = memory();
  suppressAutoLogin();
  try {
    assert.equal(claimAutoLogin(s, 1_000), false);
    assert.equal(s.data.size, 0);
  } finally {
    unsuppressAutoLogin();
  }
  assert.equal(claimAutoLogin(s, 1_000), true);
});
