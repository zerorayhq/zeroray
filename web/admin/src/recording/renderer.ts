// A canvas renderer for the drawing subset of the Guacamole protocol that
// IF-10 recordings carry (api/spec/recording.md section 2.2): layer size,
// rectangles with colour fill, image streams (img, blob, end), copy between
// layers, the layer tree (move, shade, dispose) and the pointer position.
// Every layer is an off-screen canvas; present() composites layer 0 and its
// visible descendants onto the display, which guacd's terminal (SSH,
// telnet) needs because it draws on layers 1 and up (#185). Negative layers
// are off-screen buffers. A recording is untrusted input (section 8): layer
// counts, sizes and open streams are capped, instructions beyond a cap are
// ignored and `exceeded` turns true so the player can say so.
// Instructions without a visual effect in a replay (key, sync, name,
// clipboard and file streams) are ignored. See ADR-0031.
import type { Instruction } from "./parse.ts";
import { LayerTree } from "./layers.ts";

/** Off-screen buffers (negative layers) a recording may use. */
const MAX_BUFFERS = 64;
/** Largest layer side, in pixels. */
const MAX_SIDE = 8192;
/** Pixels of all layers together (256 MiB of RGBA). */
const MAX_PIXELS = 64 * 1024 * 1024;
/** Open image streams and queued rectangles per layer. */
const MAX_STREAMS = 64;
const MAX_PATH = 4096;

interface Layer {
  canvas: HTMLCanvasElement;
  ctx: CanvasRenderingContext2D;
  path: Array<[number, number, number, number]>;
}

interface Stream {
  layer: number;
  mask: number;
  mime: string;
  x: number;
  y: number;
  data: string[];
}

/** Guacamole channel masks to canvas composite operations. */
const composite: Record<number, GlobalCompositeOperation> = {
  0x0e: "source-over",
  0x0c: "copy",
  0x06: "source-atop",
  0x0b: "destination-over",
  0x02: "source-in",
  0x04: "source-out",
  0x09: "destination-atop",
  0x01: "destination-in",
  0x08: "destination-out",
  0x0a: "xor",
};

const imageTypes = new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]);

export class RecordingRenderer {
  readonly display: HTMLCanvasElement;
  private layers = new Map<number, Layer>();
  private tree = new LayerTree();
  private streams = new Map<string, Stream>();
  pointer: { x: number; y: number } | null = null;
  private over = false;

  /** True once an instruction was ignored because of a limit. */
  get exceeded(): boolean {
    return this.over || this.tree.exceeded;
  }

  constructor(display: HTMLCanvasElement) {
    this.display = display;
    this.reset();
  }

  reset(): void {
    this.layers.clear();
    this.streams.clear();
    this.tree.reset();
    this.pointer = null;
    this.over = false;
    const l0 = this.layer(0);
    if (!l0) return;
    this.resize(l0, 1024, 768);
    l0.ctx.fillStyle = "#000";
    l0.ctx.fillRect(0, 0, 1024, 768);
    this.present();
  }

  /** Composites layer 0 and its visible descendants onto the display. */
  present(): void {
    const ctx = this.display.getContext("2d");
    const l0 = this.layers.get(0);
    if (!ctx || !l0) return;
    if (this.display.width !== l0.canvas.width || this.display.height !== l0.canvas.height) {
      this.display.width = l0.canvas.width;
      this.display.height = l0.canvas.height;
    }
    ctx.save();
    ctx.globalCompositeOperation = "copy";
    ctx.drawImage(l0.canvas, 0, 0);
    ctx.restore();
    const size = (id: number): [number, number] => {
      const c = this.layers.get(id)?.canvas;
      return c ? [c.width, c.height] : [0, 0];
    };
    for (const step of this.tree.paintOrder(size)) {
      const l = this.layers.get(step.layer);
      if (!l) continue;
      ctx.save();
      ctx.beginPath();
      ctx.rect(step.clip.x, step.clip.y, step.clip.w, step.clip.h);
      ctx.clip();
      ctx.globalAlpha = step.alpha;
      ctx.drawImage(l.canvas, step.x, step.y);
      ctx.restore();
    }
  }

  private layer(id: number): Layer | null {
    let l = this.layers.get(id);
    if (!l) {
      if (!Number.isSafeInteger(id)) return null;
      if (id > 0 && !this.tree.touch(id)) return null;
      if (id < 0 && [...this.layers.keys()].filter((k) => k < 0).length >= MAX_BUFFERS) {
        this.over = true;
        return null;
      }
      const canvas = document.createElement("canvas");
      canvas.width = 1;
      canvas.height = 1;
      const ctx = canvas.getContext("2d");
      if (!ctx) throw new Error("canvas 2d context unavailable");
      l = { canvas, ctx, path: [] };
      this.layers.set(id, l);
    }
    return l;
  }

  private resize(l: Layer, w: number, h: number): void {
    // Sizes are whole pixels, at least 1 (a 0x0 canvas cannot be drawn).
    w = Math.floor(w);
    h = Math.floor(h);
    if (!(w >= 1 && h >= 1) || (l.canvas.width === w && l.canvas.height === h)) return;
    let pixels = 0;
    for (const o of this.layers.values()) if (o !== l) pixels += o.canvas.width * o.canvas.height;
    if (w > MAX_SIDE || h > MAX_SIDE || pixels + w * h > MAX_PIXELS) {
      this.over = true;
      w = Math.min(w, MAX_SIDE);
      h = Math.min(h, MAX_SIDE);
      if (pixels + w * h > MAX_PIXELS) return;
    }
    const keep = document.createElement("canvas");
    keep.width = l.canvas.width;
    keep.height = l.canvas.height;
    keep.getContext("2d")?.drawImage(l.canvas, 0, 0);
    l.canvas.width = w;
    l.canvas.height = h;
    l.ctx.drawImage(keep, 0, 0);
  }

  /** Applies one instruction; image streams finish asynchronously. */
  async apply(ins: Instruction): Promise<void> {
    const n = (i: number) => Number(ins[i] ?? 0);
    switch (ins[0]) {
      case "size": {
        const l = this.layer(n(1));
        if (l) this.resize(l, n(2), n(3));
        return;
      }
      case "rect": {
        const l = this.layer(n(1));
        if (l && l.path.length < MAX_PATH) l.path.push([n(2), n(3), n(4), n(5)]);
        else this.over = true;
        return;
      }
      case "cfill": {
        const l = this.layer(n(2));
        if (!l) return;
        l.ctx.save();
        l.ctx.globalCompositeOperation = composite[n(1)] ?? "source-over";
        l.ctx.fillStyle = `rgba(${n(3)}, ${n(4)}, ${n(5)}, ${n(6) / 255})`;
        for (const [x, y, w, h] of l.path) l.ctx.fillRect(x, y, w, h);
        l.ctx.restore();
        l.path = [];
        return;
      }
      case "img":
        if (this.streams.size >= MAX_STREAMS && !this.streams.has(ins[1] ?? "")) {
          this.over = true;
          return;
        }
        this.streams.set(ins[1] ?? "", { mask: n(2), layer: n(3), mime: ins[4] ?? "", x: n(5), y: n(6), data: [] });
        return;
      case "blob":
        this.streams.get(ins[1] ?? "")?.data.push(ins[2] ?? "");
        return;
      case "end": {
        const s = this.streams.get(ins[1] ?? "");
        this.streams.delete(ins[1] ?? "");
        if (!s || !imageTypes.has(s.mime)) return;
        const bitmap = await decode(s.data, s.mime);
        if (!bitmap) return;
        const l = this.layer(s.layer);
        if (!l) {
          bitmap.close();
          return;
        }
        l.ctx.save();
        l.ctx.globalCompositeOperation = composite[s.mask] ?? "source-over";
        l.ctx.drawImage(bitmap, s.x, s.y);
        l.ctx.restore();
        bitmap.close();
        return;
      }
      case "copy": {
        const src = this.layer(n(1));
        const dst = this.layer(n(7));
        const [sx, sy, w, h, dx, dy] = [n(2), n(3), n(4), n(5), n(8), n(9)];
        if (!src || !dst || !(w > 0 && h > 0)) return;
        dst.ctx.save();
        dst.ctx.globalCompositeOperation = composite[n(6)] ?? "source-over";
        dst.ctx.drawImage(src.canvas, sx, sy, w, h, dx, dy, w, h);
        dst.ctx.restore();
        return;
      }
      case "move":
        if (this.layer(n(1))) this.tree.move(n(1), n(2), n(3), n(4), n(5));
        return;
      case "shade":
        if (this.layer(n(1))) this.tree.shade(n(1), n(2));
        return;
      case "dispose":
        this.dispose(n(1));
        return;
      case "mouse":
        this.pointer = { x: n(1), y: n(2) };
        return;
      default:
        return;
    }
  }

  /** Removes a layer; children of a visible layer are detached (LayerTree). */
  private dispose(id: number): void {
    if (id === 0) return;
    this.tree.dispose(id);
    this.layers.delete(id);
  }
}

async function decode(base64: string[], mime: string): Promise<ImageBitmap | null> {
  try {
    const bin = atob(base64.join(""));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return await createImageBitmap(new Blob([bytes], { type: mime }));
  } catch {
    return null;
  }
}
