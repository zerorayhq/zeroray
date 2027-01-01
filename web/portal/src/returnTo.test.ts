// Return address after login (FR-IDN-05, #146).
import assert from "node:assert/strict";
import { test } from "node:test";
import { appHostLoginURL, appHostReturnTo, loginParams, returnTo } from "./returnTo.ts";

const at = (path: string, search = "") => ({ pathname: path, search, origin: "https://portal.example.com" });

test("FR-IDN-05: the launcher needs no return address", () => {
  assert.equal(returnTo(at("/")), undefined);
});

test("FR-IDN-05: a deep link into the portal returns to itself", () => {
  assert.equal(returnTo(at("/launch/x", "?a=1")), "https://portal.example.com/launch/x?a=1");
});

test("FR-IDN-05: return_to from the data plane wins (an application opened without a session)", () => {
  const app = "https://crm.access.example.com/reports?id=7";
  assert.equal(returnTo(at("/", `?return_to=${encodeURIComponent(app)}`)), app);
});

test("a return_to that is not an absolute http(s) URL is ignored", () => {
  assert.equal(returnTo(at("/", "?return_to=javascript%3Aalert(1)")), "https://portal.example.com/?return_to=javascript%3Aalert(1)");
  assert.equal(returnTo(at("/", "?return_to=%2Frelative")), "https://portal.example.com/?return_to=%2Frelative");
});

test("FR-IDN-05: an http return_to is ignored while the portal runs on https", () => {
  assert.equal(returnTo(at("/", "?return_to=http%3A%2F%2Fcrm.example.com%2F")), "https://portal.example.com/?return_to=http%3A%2F%2Fcrm.example.com%2F");
  assert.equal(returnTo({ pathname: "/", search: "?return_to=http%3A%2F%2Fcrm.example.com%2F", origin: "http://localhost:5173" }), "http://crm.example.com/");
});

const binding = "q3cZ8m1Yy0n6E2kT9vB4hW7xL5rJ0dA1sF3gH6jK8lM";

test("FR-IDN-05: the handoff binding goes on to auth/start with its return_to (#147)", () => {
  const app = "https://crm.access.example.com/reports?id=7";
  assert.deepEqual(loginParams(at("/", `?return_to=${encodeURIComponent(app)}&binding=${binding}`)), { returnTo: app, binding });
});

test("FR-IDN-05: a binding without a usable return_to is dropped", () => {
  assert.deepEqual(loginParams(at("/", `?binding=${binding}`)), { returnTo: `https://portal.example.com/?binding=${binding}` });
  assert.equal(loginParams(at("/", `?return_to=%2Frelative&binding=${binding}`)).binding, undefined);
});

test("FR-IDN-02: an unrouted login_hint goes on to auth/start", () => {
  assert.deepEqual(loginParams(at("/", "?login_hint=%20carol%40elsewhere.example%20")), {
    returnTo: "https://portal.example.com/?login_hint=%20carol%40elsewhere.example%20",
    loginHint: "carol@elsewhere.example",
  });
  assert.deepEqual(loginParams(at("/")), {});
});

test("FR-IDN-04: prompt=login goes on to auth/start with return_to and binding", () => {
  const app = "https://crm.access.example.com/reports?id=7";
  assert.deepEqual(loginParams(at("/", `?return_to=${encodeURIComponent(app)}&binding=${binding}&prompt=login`)), {
    returnTo: app,
    binding,
    prompt: "login",
  });
  assert.equal(loginParams(at("/", "?prompt=consent")).prompt, undefined);
});

test("FR-IDN-04: prompt=login is never part of the page to come back to", () => {
  assert.deepEqual(loginParams(at("/", "?prompt=login")), { prompt: "login" });
  assert.equal(returnTo(at("/launch/x", "?prompt=login&a=1")), "https://portal.example.com/launch/x?a=1");
});

test("FR-IDN-04: the application host denied page signs in again through /.zeroray/login", () => {
  assert.equal(appHostLoginURL(), "/.zeroray/login?prompt=login");
  assert.equal(appHostLoginURL("/"), "/.zeroray/login?prompt=login");
  assert.equal(appHostLoginURL("/reports?id=7"), "/.zeroray/login?prompt=login&return_to=%2Freports%3Fid%3D7");
});

test("FR-POL-05: the denied page keeps a same-host return_to (ADR-0094 item 4)", () => {
  assert.equal(appHostReturnTo("/reports/2026?view=month&n=1"), "/reports/2026?view=month&n=1");
  assert.equal(appHostReturnTo("/a b"), "/a%20b");
  assert.equal(appHostReturnTo("/ok#frag"), "/ok");
  assert.equal(appHostReturnTo("/%2F%2Fevil.example"), "/%2F%2Fevil.example");
  assert.equal(appHostReturnTo("/.zeroray-ish/page"), "/.zeroray-ish/page");
  assert.equal(appHostReturnTo("/./%2Ezeroray-not%2Fx"), "/%2Ezeroray-not%2Fx");
  assert.equal(appHostReturnTo("/" + "a".repeat(2047)), "/" + "a".repeat(2047));
});

test("FR-POL-05, FR-IDN-05: the denied page refuses a return_to that leaves the host or is reserved", () => {
  for (const raw of [
    null,
    undefined,
    "",
    "//evil.example/x",
    "/\\evil.example",
    "\\\\evil.example",
    "https://evil.example/",
    "javascript:alert(1)",
    "JaVaScRiPt:alert(1)",
    "data:text/html,x",
    "evil.example",
    "%2F%2Fevil.example",
    "/\t/evil.example",
    "/\n/evil.example",
    "/\r/evil.example",
    "/x\u0000y",
    "/x\u007f",
    "/.zeroray/logout",
    "/.zeroray/denied?reason=pending",
    "/%2Ezeroray/logout",
    "/%2e%7aeroray/logout",
    "/a/../.zeroray/logout",
    "/a/%2E%2E/.zeroray/login",
    "/./.zeroray/login",
    "/.//evil.example",
    "/./%2Ezeroray%2F%2e%2e",
    "/./%2ezeroray%2flogout",
    "/a/../%2Ezeroray%2Fdenied",
    "/%2e/%2Ezeroray%2F",
    "/a/%2e%2e/%2Ezeroray%2Fauth?ticket=x",
    "/a/..//evil.example",
    "/%2e//evil.example",
    "/" + "a".repeat(2048),
    "/" + "é".repeat(1024),
  ]) {
    assert.equal(appHostReturnTo(raw), "/", `return_to ${JSON.stringify(raw)}`);
  }
});

test("FR-IDN-04: the second-factor link carries the validated return_to", () => {
  assert.equal(appHostLoginURL(appHostReturnTo("/reports?id=7")), "/.zeroray/login?prompt=login&return_to=%2Freports%3Fid%3D7");
  assert.equal(appHostLoginURL(appHostReturnTo("//evil.example")), "/.zeroray/login?prompt=login");
});
