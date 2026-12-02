import { test } from "node:test";
import assert from "node:assert/strict";
import {
  answerPrompt,
  collectDownload,
  promptableNames,
  readClipboard,
  sanitizeFileName,
  Status,
  uploadAckHandler,
  type InputStreamLike,
} from "./streams.ts";

class FakeStream implements InputStreamLike {
  onblob: ((data: string) => void) | null = null;
  onend: (() => void) | null = null;
  acks: [string, number][] = [];
  sendAck(message: string, code: number): void {
    this.acks.push([message, code]);
  }
  blob(bytes: Uint8Array | string): void {
    const b = typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes;
    this.onblob?.(btoa(String.fromCharCode(...b)));
  }
  end(): void {
    this.onend?.();
  }
}

// FR-ACC-06: only username, password and domain are ever asked for; the
// gateway drops argv streams for any other name.
test("credential prompt asks only promptable names FR-ACC-06", async () => {
  assert.deepEqual(promptableNames(["hostname", "username", "password", "username", "port", "domain"]), ["username", "password", "domain"]);
  let asked: string[] = [];
  const sent: [string, string][] = [];
  const got = await answerPrompt(
    ["hostname", "password", "private-key"],
    async (names) => ((asked = names), { password: "x", username: "ignored" }),
    (n, v) => sent.push([n, v]),
    () => assert.fail("declined"),
  );
  assert.deepEqual(asked, ["password"]);
  assert.deepEqual(got, ["password"]);
  assert.deepEqual(sent, [["password", "x"]]);
});

test("credential prompt with nothing promptable asks nothing FR-ACC-06", async () => {
  const got = await answerPrompt(["hostname", "port"], async () => assert.fail("asked"), () => assert.fail("sent"), () => assert.fail("declined"));
  assert.deepEqual(got, []);
});

test("declined credential prompt disconnects and sends nothing FR-ACC-06", async () => {
  let declined = false;
  await answerPrompt(["username"], async () => null, () => assert.fail("sent"), () => (declined = true));
  assert.ok(declined);
});

// FR-ACC-05: the gateway refuses uploads with ack 771 when file transfer is
// off; the user is told once.
test("upload refusal is reported once FR-ACC-05", () => {
  const seen: [string, number][] = [];
  const onack = uploadAckHandler("a.txt", (n, c) => seen.push([n, c]));
  const st = (code: number) => ({ code, isError: () => code >= 0x0100 });
  assert.equal(onack(st(Status.SUCCESS)), false);
  assert.equal(onack(st(771)), true);
  assert.equal(onack(st(771)), false);
  assert.deepEqual(seen, [["a.txt", 771]]);
});

test("clipboard text is read and acknowledged per blob FR-ACC-05", () => {
  const s = new FakeStream();
  let text: string | undefined;
  readClipboard(s, "text/plain", (t) => (text = t));
  const utf8 = new TextEncoder().encode("žluťoučký");
  s.blob(utf8.slice(0, 3)); // splits a multi-byte character
  s.blob(utf8.slice(3));
  s.end();
  assert.equal(text, "žluťoučký");
  assert.deepEqual(s.acks, [["OK", Status.SUCCESS], ["OK", Status.SUCCESS]]);
});

test("non-text clipboard is refused FR-ACC-05", () => {
  const s = new FakeStream();
  readClipboard(s, "image/png", () => assert.fail("delivered"));
  assert.deepEqual(s.acks, [["Unsupported", Status.UNSUPPORTED]]);
  assert.equal(s.onblob, null);
});

test("oversized clipboard is refused and not delivered FR-ACC-05", () => {
  const s = new FakeStream();
  readClipboard(s, "text/plain", () => assert.fail("delivered"), 4);
  s.blob("abc");
  s.blob("de");
  s.end();
  assert.deepEqual(s.acks, [["OK", Status.SUCCESS], ["Too large", Status.CLIENT_OVERRUN]]);
});

test("download is collected with a sanitized name FR-ACC-05", async () => {
  const s = new FakeStream();
  let file: Blob | undefined;
  let name = "";
  collectDownload(s, "text/plain", "../../etc/\u202epasswd", 1024, (f, n) => ((file = f), (name = n)));
  s.blob("hello ");
  s.blob("world");
  s.end();
  assert.equal(name, "passwd");
  assert.equal(await file!.text(), "hello world");
  assert.equal(s.acks.length, 3); // stream accepted, then one ack per blob
});

test("oversized download is refused and discarded FR-ACC-05", () => {
  const s = new FakeStream();
  const rejected: [string, number][] = [];
  collectDownload(s, "", "big.bin", 4, () => assert.fail("delivered"), (n, c) => rejected.push([n, c]));
  s.blob("abc");
  s.blob("de");
  s.end();
  assert.deepEqual(rejected, [["big.bin", Status.CLIENT_OVERRUN]]);
  assert.deepEqual(s.acks.at(-1), ["Too large", Status.CLIENT_OVERRUN]);
});

test("download names are sanitized FR-ACC-05", () => {
  assert.equal(sanitizeFileName("C:\\Users\\demo\\report.pdf"), "report.pdf");
  assert.equal(sanitizeFileName("..."), "download");
  assert.equal(sanitizeFileName(".bashrc"), "bashrc");
  assert.equal(sanitizeFileName("a<b>:c?.txt "), "a_b__c_.txt");
  assert.equal(sanitizeFileName("CON.txt"), "_CON.txt");
  assert.equal(sanitizeFileName("in\u0000voice\u200f.exe"), "invoice.exe");
  const long = sanitizeFileName("x".repeat(500) + ".tar.gz");
  assert.equal(Array.from(long).length, 200);
  assert.ok(long.endsWith(".gz"));
});
