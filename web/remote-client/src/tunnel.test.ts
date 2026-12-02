import { test } from "node:test";
import assert from "node:assert/strict";
import { ZeroRayTunnel, type SocketLike, type TunnelOptions } from "./tunnel.ts";
import { encode, SUBPROTOCOL } from "./protocol.ts";

class FakeSocket implements SocketLike {
  readonly protocol = SUBPROTOCOL;
  onopen: ((ev: unknown) => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: ((ev: { code: number; reason: string }) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  sent: string[] = [];
  closedWith: number | undefined;
  readonly url: string;
  readonly proto: string;
  constructor(url: string, proto: string) {
    this.url = url;
    this.proto = proto;
  }
  send(data: string): void {
    this.sent.push(data);
  }
  close(code?: number): void {
    this.closedWith = code;
  }
  server(text: string): void {
    this.onmessage?.({ data: text });
  }
}

function setup(extra: Partial<TunnelOptions> = {}) {
  let sock: FakeSocket | undefined;
  const events: string[] = [];
  let tick: (() => void) | undefined;
  const t = new ZeroRayTunnel({
    url: "wss://portal.example.test/remote/v1/connect?application=a",
    initialSize: () => ({ width: 1280, height: 720, dpi: 96 }),
    onRecordingNotice: () => true,
    onRecordingState: (m, s) => events.push(`rec:${m}:${s}`),
    onStatus: (s) => events.push(`status:${s}`),
    onEnd: (r, c) => events.push(`end:${r}:${c}`),
    socketFactory: (u, p) => (sock = new FakeSocket(u, p)),
    setInterval: (fn) => ((tick = fn), 1),
    clearInterval: () => {},
    ...extra,
  });
  const got: string[] = [];
  t.oninstruction = (op, args) => got.push(encode(op, ...args));
  t.connect("hostname=evil.example");
  sock!.onopen?.({});
  return { t, sock: sock!, events, got, tick: () => tick?.() };
}

// IF-7 section 3 step 2: the first message is the handshake size; the
// Guacamole connect data cannot reach the server (FR-ACC-03).
test("first message is the handshake size and connect data is ignored FR-ACC-03", () => {
  const { sock } = setup();
  assert.equal(sock.proto, SUBPROTOCOL);
  assert.ok(!sock.url.includes("evil"));
  assert.equal(sock.sent[0], "4.size,4.1280,3.720,2.96;");
});

// IF-7 section 4: the notice is acknowledged only after consent, and the
// indicator state is reported (FR-REC-02).
test("recording notice is acknowledged and states are reported FR-REC-02", async () => {
  let asked = "";
  const { sock, events } = setup({ onRecordingNotice: (m) => ((asked = m), true) });
  sock.server(encode("", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a73") + encode("zeroray-status", "authorizing"));
  sock.server(encode("zeroray-recording", "required", "notice"));
  await new Promise((r) => setImmediate(r));
  assert.equal(asked, "required");
  assert.ok(sock.sent.includes("21.zeroray-recording-ack,8.required;"));
  sock.server(encode("zeroray-recording", "required", "active"));
  assert.deepEqual(events, ["status:authorizing", "rec:required:notice", "rec:required:active"]);
});

test("declining the recording notice disconnects FR-REC-02", async () => {
  const { sock, events } = setup({ onRecordingNotice: () => false });
  sock.server(encode("zeroray-recording", "on", "notice"));
  await new Promise((r) => setImmediate(r));
  assert.ok(!sock.sent.some((m) => m.includes("recording-ack")));
  assert.equal(sock.closedWith, 1000);
  assert.ok(events.includes("end:ended:1000"));
});

// Session instructions go to the Guacamole client; control and internal
// instructions do not.
test("instruction routing and keepalive FR-ACC-03", () => {
  const { sock, got, tick } = setup();
  sock.server(encode("", "chan") + encode("rect", 0, 0, 0, 1, 1) + encode("zeroray-unknown", "x") + encode("sync", 7));
  assert.deepEqual(got, ["4.rect,1.0,1.0,1.0,1.1,1.1;", "4.sync,1.7;"]);
  tick();
  const ping = sock.sent.at(-1)!;
  assert.match(ping, /^0\.,4\.ping,\d+\.\d+;$/);
  // The echo of our own ping is not answered; a server ping is echoed once.
  const before = sock.sent.length;
  sock.server(ping);
  assert.equal(sock.sent.length, before);
  sock.server(encode("", "ping", "42"));
  assert.equal(sock.sent.at(-1), encode("", "ping", "42"));
  sock.server(encode("", "ping", "42"));
  assert.equal(sock.sent.length, before + 1);
});

// A revocation close (4403) ends the session with a clear reason within
// the data plane's 2 s bound (FR-ACC-03 acceptance criterion).
test("revocation close reports the revoked reason FR-ACC-03", () => {
  const { sock, events, t } = setup();
  sock.onclose?.({ code: 4403, reason: "access revoked" });
  assert.ok(events.includes("end:revoked:4403"));
  assert.equal(t.isConnected(), false);
});

test("binary or malformed messages close with 4400 FR-ACC-03", () => {
  const { sock } = setup();
  sock.server("4.size");
  assert.equal(sock.closedWith, 4400);
});

// Guacamole.Client.disconnect sends `disconnect` and then closes the
// tunnel; the instruction goes out once and the socket closes with 1000.
test("client disconnect sends one disconnect instruction FR-ACC-03", () => {
  const { t, sock, events } = setup();
  sock.server(encode("", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a73"));
  t.sendMessage("disconnect");
  t.disconnect();
  assert.equal(sock.sent.filter((m) => m === "10.disconnect;").length, 1);
  assert.equal(sock.closedWith, 1000);
  assert.ok(events.some((e) => e.startsWith("end:")));
});

test("tunnel disconnect alone still sends disconnect FR-ACC-03", () => {
  const { t, sock } = setup();
  sock.server(encode("", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a73"));
  t.disconnect();
  assert.equal(sock.sent.filter((m) => m === "10.disconnect;").length, 1);
});
