// The layer tree of the Guacamole display that IF-10 recordings carry
// (api/spec/recording.md section 2.2). Layer 0 is the display; every other
// visible layer (index > 0) starts attached to layer 0 at (0, 0), z 0 and
// fully opaque, and `move` re-parents and positions it, `shade` sets its
// opacity. guacd's terminal (SSH, telnet) draws on layers 1 and up, so a
// replay that paints only layer 0 stays black. Negative indexes are
// off-screen buffers and never visible.
//
// As in the Guacamole client, `dispose` detaches a visible layer: its
// children stay with their contents but are not shown until a `move`
// attaches them again; siblings of equal z paint in attach order, and a
// re-parented layer goes last. Layer transforms (`distort`) are not
// supported; guacd's terminal, VNC and RDP do not use them.
//
// A recording is untrusted input (section 8): the tree holds at most
// MAX_LAYERS visible layers at most MAX_DEPTH deep, every walk is iterative,
// and instructions beyond the limits are ignored and flagged in `exceeded`.
// Pure, so node --test checks it without a canvas.

/** Visible layers a recording may use; guacd uses a handful. */
export const MAX_LAYERS = 64;
/** Depth of the tree below layer 0. */
export const MAX_DEPTH = 16;

/** Parent of a layer whose parent was disposed: not painted. */
const DETACHED = -1;

export interface LayerPlacement {
  parent: number;
  x: number;
  y: number;
  z: number;
  /** 0 to 255, as in the `shade` instruction. */
  opacity: number;
}

export interface Rect {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface PaintStep {
  layer: number;
  /** Position of the layer's origin on the display. */
  x: number;
  y: number;
  /** Effective opacity, 0 to 1 (the product of the layer and its ancestors). */
  alpha: number;
  /** The visible part on the display: the intersection of all ancestor bounds. */
  clip: Rect;
}

export class LayerTree {
  private nodes = new Map<number, LayerPlacement>();
  /** Children per parent in attach order. */
  private children = new Map<number, Set<number>>();
  /** True once an instruction was ignored because of a limit. */
  exceeded = false;

  reset(): void {
    this.nodes.clear();
    this.children.clear();
    this.exceeded = false;
  }

  /**
   * Registers a visible layer with the default placement on first use.
   * Returns false for a layer that is not visible or over MAX_LAYERS.
   */
  touch(layer: number): boolean {
    if (!Number.isSafeInteger(layer) || layer <= 0) return false;
    if (this.nodes.has(layer)) return true;
    if (this.nodes.size >= MAX_LAYERS) {
      this.exceeded = true;
      return false;
    }
    this.nodes.set(layer, { parent: 0, x: 0, y: 0, z: 0, opacity: 255 });
    this.attach(layer, 0);
    return true;
  }

  move(layer: number, parent: number, x: number, y: number, z: number): void {
    if (parent < 0 || parent === layer || !Number.isSafeInteger(parent)) return;
    if (!this.touch(layer) || (parent > 0 && !this.touch(parent))) return;
    // Reject cycles and trees deeper than MAX_DEPTH. Both walks are bounded
    // by MAX_LAYERS.
    let depth = 1;
    for (let p = parent; p > 0; p = this.nodes.get(p)?.parent ?? 0) {
      if (p === layer) return;
      if (++depth > MAX_LAYERS) return;
    }
    if (depth + this.height(layer) > MAX_DEPTH) {
      this.exceeded = true;
      return;
    }
    const n = this.nodes.get(layer);
    if (!n) return;
    this.detach(layer, n.parent);
    Object.assign(n, { parent, x: finite(x), y: finite(y), z: finite(z) });
    this.attach(layer, parent);
  }

  shade(layer: number, opacity: number): void {
    if (!this.touch(layer)) return;
    const n = this.nodes.get(layer);
    if (n) n.opacity = Math.max(0, Math.min(255, finite(opacity)));
  }

  /** Removes a visible layer; its children are detached, not removed. */
  dispose(layer: number): void {
    const n = this.nodes.get(layer);
    if (!n) return;
    this.detach(layer, n.parent);
    this.nodes.delete(layer);
    for (const child of this.children.get(layer) ?? []) {
      const c = this.nodes.get(child);
      if (c) c.parent = DETACHED;
      this.attach(child, DETACHED);
    }
    this.children.delete(layer);
  }

  placement(layer: number): LayerPlacement | undefined {
    return this.nodes.get(layer);
  }

  /**
   * The visible layers above layer 0 in paint order: depth first from layer
   * 0, siblings by z and then attach order. size returns a layer's current
   * width and height. Fully transparent or clipped-away layers and their
   * descendants are left out.
   */
  paintOrder(size: (layer: number) => [number, number]): PaintStep[] {
    const out: PaintStep[] = [];
    const [w0, h0] = size(0);
    type Frame = { id: number; ox: number; oy: number; alpha: number; clip: Rect };
    const stack: Frame[] = [];
    const push = (parent: number, ox: number, oy: number, alpha: number, clip: Rect) => {
      const ids = [...(this.children.get(parent) ?? [])];
      // Stable sort: equal z keeps attach order.
      ids.sort((a, b) => (this.nodes.get(a)?.z ?? 0) - (this.nodes.get(b)?.z ?? 0));
      for (let i = ids.length - 1; i >= 0; i--) stack.push({ id: ids[i] ?? 0, ox, oy, alpha, clip });
    };
    push(0, 0, 0, 1, { x: 0, y: 0, w: w0, h: h0 });
    while (stack.length > 0 && out.length <= MAX_LAYERS) {
      const f = stack.pop();
      const n = f && this.nodes.get(f.id);
      if (!f || !n) continue;
      const x = f.ox + n.x;
      const y = f.oy + n.y;
      const a = f.alpha * (n.opacity / 255);
      const [w, h] = size(f.id);
      const c = intersect(f.clip, { x, y, w, h });
      if (a <= 0 || c.w <= 0 || c.h <= 0) continue;
      out.push({ layer: f.id, x, y, alpha: a, clip: c });
      push(f.id, x, y, a, c);
    }
    return out;
  }

  /** Height of the subtree below a layer (0 for a leaf), iteratively. */
  private height(layer: number): number {
    let max = 0;
    const stack: Array<[number, number]> = [[layer, 0]];
    let seen = 0;
    while (stack.length > 0 && seen++ <= MAX_LAYERS) {
      const [id, d] = stack.pop() ?? [0, 0];
      if (d > max) max = d;
      for (const c of this.children.get(id) ?? []) stack.push([c, d + 1]);
    }
    return max;
  }

  private attach(layer: number, parent: number): void {
    let set = this.children.get(parent);
    if (!set) {
      set = new Set();
      this.children.set(parent, set);
    }
    set.add(layer);
  }

  private detach(layer: number, parent: number): void {
    this.children.get(parent)?.delete(layer);
  }
}

function finite(v: number): number {
  return Number.isFinite(v) ? v : 0;
}

function intersect(a: Rect, b: Rect): Rect {
  const x = Math.max(a.x, b.x);
  const y = Math.max(a.y, b.y);
  const w = Math.min(a.x + a.w, b.x + b.w) - x;
  const h = Math.min(a.y + a.h, b.y + b.h) - y;
  return { x, y, w: Math.max(0, w), h: Math.max(0, h) };
}
