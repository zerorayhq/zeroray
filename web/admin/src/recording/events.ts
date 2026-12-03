// Event timeline of a recording (FR-REC-04, issue #49): the player derives
// jump targets from the IF-10 recording stream itself (api/spec/recording.md
// section 2), so no API change is needed. Pure, so node --test checks it.
//
// Typed text is never shown: the timeline says that keys were pressed, not
// which ones, because keystrokes can include passwords typed on the target.
import type { ParsedRecording } from "./parse.ts";

export type EventKind = "start" | "resize" | "idle" | "typing" | "click" | "clipboard" | "file" | "error" | "end";

export interface TimelineEvent {
  /** Milliseconds since started_at. */
  offset: number;
  kind: EventKind;
  /** Short untrusted text from the recording (size, file name, error text, end reason). */
  detail?: string;
  /** Length of an idle period, in milliseconds. */
  duration?: number;
}

/** A gap of at least this long without screen changes or input is an idle period. */
export const IDLE_MS = 10_000;
/** Input more than this far apart starts a new typing or click burst. */
export const BURST_GAP_MS = 2_000;
/** Skip-idle keeps this much of an idle period before jumping to its end. */
export const IDLE_LEAD_MS = 1_000;
/**
 * Soft upper bound of listed events, so a long recording cannot flood the
 * page. Only input bursts (typing, clicks) are thinned to stay within it;
 * every other event, idle periods in particular, is always kept, because
 * skip-idle and previous/next navigation rely on them.
 */
export const MAX_EVENTS = 1_000;

export interface Timeline {
  events: TimelineEvent[];
  /** True when input bursts were thinned to stay within MAX_EVENTS. */
  shortened: boolean;
}

/** Kinds that may be thinned on long recordings. */
const thinnable = new Set<EventKind>(["typing", "click"]);

const quiet = new Set(["sync", "nop"]);

/** Order of events at the same offset. */
const order: Record<EventKind, number> = { start: 0, idle: 1, resize: 2, typing: 3, click: 4, clipboard: 5, file: 6, error: 7, end: 8 };

/** Derives the jump targets of a recording, sorted by offset. */
export function deriveEvents(rec: ParsedRecording): Timeline {
  const out: TimelineEvent[] = [{ offset: 0, kind: "start" }];
  let sizeSeen = false;
  let lastKey = -Infinity;
  let lastClick = -Infinity;
  let mouseMask = "0";
  let lastActive: number | null = null;
  for (const frame of rec.frames) {
    const at = frame.offset;
    let active = false;
    for (const ins of frame.instructions) {
      const op = ins[0] ?? "";
      if (!quiet.has(op)) active = true;
      switch (op) {
        case "size":
          // Only the default layer is the display; the first size is the
          // initial resolution, not a change.
          if (ins[1] === "0") {
            if (sizeSeen) out.push({ offset: at, kind: "resize", detail: `${ins[2] ?? "?"}×${ins[3] ?? "?"}` });
            sizeSeen = true;
          }
          break;
        case "key":
          if (ins[2] === "1") {
            if (at - lastKey > BURST_GAP_MS) out.push({ offset: at, kind: "typing" });
            lastKey = at;
          }
          break;
        case "mouse":
          // Browser mouse instructions have three arguments (x, y, mask);
          // a click is a change from no button to a pressed button.
          if (ins.length === 4) {
            const mask = ins[3] ?? "0";
            if (mouseMask === "0" && mask !== "0") {
              if (at - lastClick > BURST_GAP_MS) out.push({ offset: at, kind: "click" });
              lastClick = at;
            }
            mouseMask = mask;
          }
          break;
        case "clipboard":
          out.push({ offset: at, kind: "clipboard" });
          break;
        case "file":
          out.push({ offset: at, kind: "file", detail: ins[3] ?? "" });
          break;
        case "error":
          out.push({ offset: at, kind: "error", detail: ins[1] ?? "" });
          break;
      }
    }
    if (active) {
      if (lastActive !== null && at - lastActive >= IDLE_MS) out.push({ offset: lastActive, kind: "idle", duration: at - lastActive });
      lastActive = at;
    }
  }
  if (lastActive !== null && rec.duration - lastActive >= IDLE_MS) out.push({ offset: lastActive, kind: "idle", duration: rec.duration - lastActive });
  out.push({ offset: rec.duration, kind: "end", ...(rec.end ? { detail: rec.end.reason } : {}) });
  const sorted = out.sort((a, b) => a.offset - b.offset || order[a.kind] - order[b.kind]);
  if (sorted.length <= MAX_EVENTS) return { events: sorted, shortened: false };
  return { events: thinBursts(sorted, rec.duration), shortened: true };
}

/**
 * Keeps every event that is not an input burst and at most one burst per
 * equal slice of the duration, so the bursts that remain are spread over
 * the whole recording instead of being cut off after a point.
 */
function thinBursts(sorted: readonly TimelineEvent[], duration: number): TimelineEvent[] {
  const kept = sorted.filter((e) => !thinnable.has(e.kind));
  const budget = Math.max(0, MAX_EVENTS - kept.length);
  if (budget === 0) return kept;
  const slice = Math.max(1, duration) / budget;
  const used = new Set<number>();
  for (const e of sorted) {
    if (!thinnable.has(e.kind)) continue;
    const bucket = Math.min(budget - 1, Math.floor(e.offset / slice));
    if (used.has(bucket)) continue;
    used.add(bucket);
    kept.push(e);
  }
  return kept.sort((a, b) => a.offset - b.offset || order[a.kind] - order[b.kind]);
}

/** The first event strictly after the position, or null. */
export function nextEvent(events: readonly TimelineEvent[], position: number): TimelineEvent | null {
  // A small tolerance, so pressing "next" right after a jump moves on.
  return events.find((e) => e.offset > position + 50) ?? null;
}

/** The last event strictly before the position, or null (with a tolerance so it does not stick). */
export function previousEvent(events: readonly TimelineEvent[], position: number): TimelineEvent | null {
  let found: TimelineEvent | null = null;
  for (const e of events) {
    if (e.offset < position - 1_000) found = e;
    else break;
  }
  return found;
}

/**
 * With skip-idle on: the position to jump to when the playback position is
 * inside an idle period (after its lead), or null to keep playing.
 */
export function idleSkipTarget(events: readonly TimelineEvent[], position: number): number | null {
  for (const e of events) {
    if (e.kind !== "idle" || e.duration === undefined) continue;
    const end = e.offset + e.duration;
    if (position >= e.offset + IDLE_LEAD_MS && position < end) return end;
  }
  return null;
}

/** Index of the event that is current at the position (the last one at or before it), or -1. */
export function currentEventIndex(events: readonly TimelineEvent[], position: number): number {
  let idx = -1;
  for (let i = 0; i < events.length; i++) {
    if ((events[i]?.offset ?? 0) <= position) idx = i;
    else break;
  }
  return idx;
}
