// Stream handling for the remote client, kept free of DOM and
// guacamole-common-js dependencies so it runs under `node --test`:
// credential prompt filtering (FR-ACC-06), clipboard and file download
// readers with size caps, upload rejection (FR-ACC-05) and download file
// name sanitizing.

/** Guacamole status codes used by the client (Guacamole protocol 1.5). */
export const Status = {
  SUCCESS: 0x0000,
  UNSUPPORTED: 0x0100,
  CLIENT_OVERRUN: 0x030d,
} as const;

/** The part of a Guacamole input stream the readers use. */
export interface InputStreamLike {
  onblob: ((data: string) => void) | null;
  onend: (() => void) | null;
  sendAck(message: string, code: number): void;
}

/** The part of a Guacamole status the upload handler uses. */
export interface StatusLike {
  code: number;
  isError(): boolean;
}

export type PromptName = "username" | "password" | "domain";

export interface Credentials {
  username?: string;
  password?: string;
  domain?: string;
}

const promptable: ReadonlySet<string> = new Set(["username", "password", "domain"]);

/**
 * Returns the parameters the user may answer. The gateway only forwards
 * `argv` streams for these names (IF-7 section 3.1), so asking for anything
 * else would only produce input the gateway drops.
 */
export function promptableNames(names: readonly string[]): PromptName[] {
  const out: PromptName[] = [];
  for (const n of names) if (promptable.has(n) && !out.includes(n as PromptName)) out.push(n as PromptName);
  return out;
}

/**
 * Answers a `required` instruction: asks the user for the promptable names
 * and sends each value; a declined prompt calls `decline`. Returns the names
 * that were sent.
 */
export async function answerPrompt(
  names: readonly string[],
  ask: ((names: PromptName[]) => Promise<Credentials | null>) | undefined,
  send: (name: PromptName, value: string) => void,
  decline: () => void,
): Promise<PromptName[]> {
  const asked = promptableNames(names);
  if (asked.length === 0 || !ask) return [];
  const values = await ask(asked);
  if (!values) {
    decline();
    return [];
  }
  for (const name of asked) send(name, values[name] ?? "");
  return asked;
}

function decodeBase64(data: string): Uint8Array {
  const bin = atob(data);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Default cap for text received on the clipboard (1 MiB). */
export const DEFAULT_MAX_CLIPBOARD_BYTES = 1 << 20;

/**
 * Reads clipboard text from the remote session. Non-text clipboard data is
 * refused with UNSUPPORTED; text above `maxBytes` is refused with
 * CLIENT_OVERRUN and not delivered.
 */
export function readClipboard(
  stream: InputStreamLike,
  mimetype: string,
  onText: (text: string) => void,
  maxBytes: number = DEFAULT_MAX_CLIPBOARD_BYTES,
): void {
  if (!mimetype.startsWith("text/")) {
    stream.sendAck("Unsupported", Status.UNSUPPORTED);
    return;
  }
  const decoder = new TextDecoder("utf-8");
  let text = "";
  let length = 0;
  stream.onblob = (data) => {
    const bytes = decodeBase64(data);
    length += bytes.byteLength;
    if (length > maxBytes) {
      stream.onblob = null;
      stream.onend = null;
      stream.sendAck("Too large", Status.CLIENT_OVERRUN);
      return;
    }
    text += decoder.decode(bytes, { stream: true });
    stream.sendAck("OK", Status.SUCCESS);
  };
  stream.onend = () => {
    stream.onblob = null;
    stream.onend = null;
    onText(text + decoder.decode());
  };
}

/** Default cap for one downloaded file (512 MiB); the whole file is held in memory. */
export const DEFAULT_MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024;

/**
 * Collects a file download into a Blob. Each blob is acknowledged so the
 * target sends the next one; above `maxBytes` the stream is refused with
 * CLIENT_OVERRUN, the collected data is discarded and `onReject` is called.
 */
export function collectDownload(
  stream: InputStreamLike,
  mimetype: string,
  name: string,
  maxBytes: number,
  onFile: (file: Blob, name: string) => void,
  onReject?: (name: string, status: number) => void,
): void {
  const safeName = sanitizeFileName(name);
  let parts: Uint8Array[] = [];
  let length = 0;
  stream.onblob = (data) => {
    const bytes = decodeBase64(data);
    length += bytes.byteLength;
    if (length > maxBytes) {
      parts = [];
      stream.onblob = null;
      stream.onend = null;
      stream.sendAck("Too large", Status.CLIENT_OVERRUN);
      onReject?.(safeName, Status.CLIENT_OVERRUN);
      return;
    }
    parts.push(bytes);
    stream.sendAck("OK", Status.SUCCESS);
  };
  stream.onend = () => {
    stream.onblob = null;
    stream.onend = null;
    const blob = new Blob(parts as BlobPart[], { type: mimetype || "application/octet-stream" });
    parts = [];
    onFile(blob, safeName);
  };
  // Accept the stream; the target starts sending blobs after this ack.
  stream.sendAck("OK", Status.SUCCESS);
}

/**
 * Returns the `onack` handler for an upload: the first error status (for
 * example the gateway's 771 refusal when file transfer is off, IF-7 section
 * 3.1) calls `onReject` once.
 */
export function uploadAckHandler(name: string, onReject: ((name: string, status: number) => void) | undefined): (status: StatusLike) => boolean {
  let failed = false;
  return (status) => {
    if (!status.isError() || failed) return false;
    failed = true;
    onReject?.(name, status.code);
    return true;
  };
}

/** Longest file name kept, in code points. */
const MAX_NAME = 200;

// Code point ranges removed from file names: C0 and C1 controls, the Arabic
// letter mark, zero-width and bidirectional marks, line and paragraph
// separators, bidirectional embeddings and overrides, invisible operators
// and isolates, and the byte order mark.
const hiddenRanges: readonly [number, number][] = [
  [0x0000, 0x001f],
  [0x007f, 0x009f],
  [0x061c, 0x061c],
  [0x200b, 0x200f],
  [0x2028, 0x202e],
  [0x2060, 0x206f],
  [0xfeff, 0xfeff],
];

function isHiddenChar(cp: number): boolean {
  return hiddenRanges.some(([lo, hi]) => cp >= lo && cp <= hi);
}

/**
 * Makes a name from the remote session safe to offer as a download name:
 * keeps only the last path segment, removes control and bidirectional
 * formatting characters and characters that are invalid in common file
 * systems, strips leading dots and trailing dots and spaces, avoids
 * reserved device names and limits the length. Returns "download" when
 * nothing usable is left.
 */
export function sanitizeFileName(name: string): string {
  let n = String(name ?? "");
  const slash = Math.max(n.lastIndexOf("/"), n.lastIndexOf("\\"));
  if (slash >= 0) n = n.slice(slash + 1);
  // C0/C1 controls, bidi controls, zero-width and other format characters.
  n = Array.from(n).filter((ch) => !isHiddenChar(ch.codePointAt(0)!)).join("");
  n = n.replace(/[<>:"|?*]/g, "_");
  n = n.replace(/^[.\s]+/, "").replace(/[.\s]+$/, "");
  if (/^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i.test(n)) n = "_" + n;
  const chars = Array.from(n);
  if (chars.length > MAX_NAME) {
    const dot = chars.lastIndexOf(".");
    const ext = dot > 0 && chars.length - dot <= 16 ? chars.slice(dot) : [];
    n = chars.slice(0, MAX_NAME - ext.length).concat(ext).join("");
  }
  return n || "download";
}
