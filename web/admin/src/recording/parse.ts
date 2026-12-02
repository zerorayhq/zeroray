// Parser of the IF-10 recording file (api/spec/recording.md section 2): a
// sequence of Guacamole protocol instructions, with the ZeroRay header
// and end instructions and one timestamp `sync` per frame group. Pure, so
// node --test runs it against the samples in api/spec/testdata/recording.

export type Instruction = readonly string[];

export interface Frame {
  /** Milliseconds since started_at (the sync offset that closes the group). */
  offset: number;
  instructions: Instruction[];
}

export interface RecordingHeader {
  format: string;
  recordingId: string;
  sessionId: string;
  applicationId: string;
  userId: string;
  protocol: string;
  mode: string;
  startedAt: string;
}

export interface ParsedRecording {
  header: RecordingHeader | null;
  end: { reason: string; endedAt: string } | null;
  frames: Frame[];
  /** Offset of the last frame, in milliseconds. */
  duration: number;
}

export class RecordingFormatError extends Error {
  readonly position: number;

  constructor(message: string, position: number) {
    super(`${message} at code point ${position}`);
    this.name = "RecordingFormatError";
    this.position = position;
  }
}

/** Splits Guacamole protocol text into instructions. Lengths count Unicode code points. */
export function parseInstructions(text: string): Instruction[] {
  const cps = Array.from(text);
  const out: Instruction[] = [];
  let i = 0;
  while (i < cps.length) {
    const elems: string[] = [];
    for (;;) {
      let n = 0;
      let digits = 0;
      while (i < cps.length && cps[i] !== ".") {
        const c = cps[i] ?? "";
        if (c < "0" || c > "9") throw new RecordingFormatError("expected element length", i);
        n = n * 10 + Number(c);
        digits++;
        i++;
      }
      if (digits === 0 || cps[i] !== ".") throw new RecordingFormatError("expected '.'", i);
      i++;
      if (i + n > cps.length) throw new RecordingFormatError("truncated element", i);
      elems.push(cps.slice(i, i + n).join(""));
      i += n;
      const term = cps[i];
      i++;
      if (term === ";") break;
      if (term !== ",") throw new RecordingFormatError("expected ',' or ';'", i - 1);
    }
    out.push(elems);
  }
  return out;
}

/** Groups instructions into timed frames and reads the header and end. */
export function parseRecording(text: string): ParsedRecording {
  const all = parseInstructions(text);
  let header: RecordingHeader | null = null;
  let end: ParsedRecording["end"] = null;
  const frames: Frame[] = [];
  let current: Instruction[] = [];
  for (const ins of all) {
    const op = ins[0];
    if (op === "zeroray-recording-header") {
      header = {
        format: ins[1] ?? "",
        recordingId: ins[2] ?? "",
        sessionId: ins[3] ?? "",
        applicationId: ins[4] ?? "",
        userId: ins[5] ?? "",
        protocol: ins[6] ?? "",
        mode: ins[7] ?? "",
        startedAt: ins[8] ?? "",
      };
      continue;
    }
    if (op === "zeroray-recording-end") {
      end = { reason: ins[1] ?? "", endedAt: ins[2] ?? "" };
      continue;
    }
    current.push(ins);
    if (op === "sync") {
      const offset = Number(ins[1] ?? 0);
      frames.push({ offset: Number.isFinite(offset) ? offset : 0, instructions: current });
      current = [];
    }
  }
  if (current.length > 0) {
    frames.push({ offset: frames.at(-1)?.offset ?? 0, instructions: current });
  }
  return { header, end, frames, duration: frames.at(-1)?.offset ?? 0 };
}

/** Index of the last frame at or before the offset (binary search), or -1. */
export function frameAt(frames: readonly Frame[], offset: number): number {
  let lo = 0;
  let hi = frames.length - 1;
  let best = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if ((frames[mid]?.offset ?? 0) <= offset) {
      best = mid;
      lo = mid + 1;
    } else hi = mid - 1;
  }
  return best;
}

/** "m:ss" or "h:mm:ss" for a duration in milliseconds. */
export function formatDuration(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${m}:${pad(s)}`;
}
