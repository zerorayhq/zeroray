// Return address after login (FR-IDN-05, #146).
import assert from "node:assert/strict";
import { test } from "node:test";
import { appHostLoginURL, loginParams, returnTo } from "./returnTo.ts";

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
