// IF-7 wire format (api/spec/remote-channel.md section 2): Guacamole
// instructions as text, element lengths in Unicode code points. The stock
// guacamole-common-js tunnels count UTF-16 code units, which breaks on
// characters outside the Basic Multilingual Plane, so the ZeroRay tunnel
// uses this codec instead.

export const SUBPROTOCOL = "zeroray-remote.v1";

export interface Instruction {
  opcode: string;
  args: string[];
}

function codePoints(s: string): number {
  let n = 0;
  for (const _ of s) n++;
  return n;
}

function element(value: string): string {
  return `${codePoints(value)}.${value}`;
}

/** Encodes one instruction. */
export function encode(opcode: string, ...args: (string | number)[]): string {
  let out = element(opcode);
  for (const a of args) out += "," + element(String(a));
  return out + ";";
}

export class ProtocolError extends Error {}

/**
 * Parses a WebSocket message holding one or more complete instructions
 * (IF-7 section 2: an instruction never spans two messages).
 */
export function parseMessage(message: string): Instruction[] {
  const out: Instruction[] = [];
  const cps = Array.from(message);
  let i = 0;
  let elems: string[] = [];
  while (i < cps.length) {
    let len = 0;
    let digits = 0;
    while (i < cps.length && cps[i]! >= "0" && cps[i]! <= "9") {
      len = len * 10 + (cps[i]!.charCodeAt(0) - 48);
      digits++;
      i++;
      if (digits > 9) throw new ProtocolError("length too long");
    }
    if (digits === 0 || cps[i] !== ".") throw new ProtocolError("malformed length");
    i++;
    if (i + len > cps.length) throw new ProtocolError("truncated element");
    elems.push(cps.slice(i, i + len).join(""));
    i += len;
    const term = cps[i];
    i++;
    if (term === ",") continue;
    if (term !== ";") throw new ProtocolError("malformed terminator");
    out.push({ opcode: elems[0]!, args: elems.slice(1) });
    elems = [];
  }
  if (elems.length > 0) throw new ProtocolError("incomplete instruction");
  return out;
}

/** Close codes of IF-7 section 5. */
export const CloseCode = {
  normal: 1000,
  goingAway: 1001,
  protocol: 4400,
  unauthenticated: 4401,
  forbidden: 4403,
  idle: 4408,
  pending: 4409,
  recordingRequired: 4412,
  rateLimited: 4429,
  internal: 4500,
  targetUnavailable: 4502,
  browserUnresponsive: 4504,
} as const;

/**
 * The reason a session ended, as a key the embedding UI translates
 * (FR-UI-01: this package carries no visible text).
 */
export type EndReason =
  | "ended"
  | "server_restart"
  | "protocol_error"
  | "session_expired"
  | "revoked"
  | "idle_timeout"
  | "decision_pending"
  | "recording_failed"
  | "rate_limited"
  | "internal_error"
  | "target_unavailable"
  | "connection_lost";

/** Maps a WebSocket close code to an end reason. */
export function endReason(code: number): EndReason {
  switch (code) {
    case CloseCode.normal:
      return "ended";
    case CloseCode.goingAway:
      return "server_restart";
    case CloseCode.protocol:
      return "protocol_error";
    case CloseCode.unauthenticated:
      return "session_expired";
    case CloseCode.forbidden:
      return "revoked";
    case CloseCode.idle:
      return "idle_timeout";
    case CloseCode.pending:
      return "decision_pending";
    case CloseCode.recordingRequired:
      return "recording_failed";
    case CloseCode.rateLimited:
      return "rate_limited";
    case CloseCode.internal:
      return "internal_error";
    case CloseCode.targetUnavailable:
      return "target_unavailable";
    default:
      return "connection_lost";
  }
}

/** Whether offering a reconnect makes sense after this end reason. */
export function reconnectable(reason: EndReason): boolean {
  return (
    reason === "server_restart" ||
    reason === "decision_pending" ||
    reason === "rate_limited" ||
    reason === "target_unavailable" ||
    reason === "connection_lost" ||
    reason === "internal_error"
  );
}
