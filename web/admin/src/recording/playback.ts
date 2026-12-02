// Applies recorded frames to a renderer and decides when to composite the
// display (FR-REC-04). present() costs time in proportion to the canvas size,
// not to the frame, so it runs only after the frames applied since the last
// present took at least max(16 ms, 4 times the cost of that present), and
// always after the final frame, so a seek shows its target frame at once.
// Pure, so node --test checks it with a fake clock.
import type { Frame } from "./parse.ts";
import type { Instruction } from "./parse.ts";

export interface FrameTarget {
  apply(ins: Instruction): Promise<void> | void;
  present(): void;
}

/** Minimum apply time between two presents, in milliseconds. */
export const PRESENT_INTERVAL_MS = 16;

/**
 * Applies frames from+1 through to, calling onApplied after each, and
 * presents as described above. now is a monotonic clock in milliseconds.
 */
export async function applyFrames(
  frames: readonly Frame[],
  from: number,
  to: number,
  target: FrameTarget,
  onApplied: (index: number) => void,
  now: () => number = () => performance.now(),
): Promise<number> {
  let presents = 0;
  let since = now();
  let cost = 0;
  for (let i = from + 1; i <= to; i++) {
    for (const ins of frames[i]?.instructions ?? []) await target.apply(ins);
    onApplied(i);
    const t = now();
    if (i === to || t - since >= Math.max(PRESENT_INTERVAL_MS, 4 * cost)) {
      target.present();
      presents++;
      since = now();
      cost = since - t;
    }
  }
  return presents;
}
