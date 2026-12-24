// A modified client on the session's own IF-7 channel (threat model F3,
// issue #354): the page's WebSocket constructor is wrapped before the portal
// loads, so the feature can send instructions on the very channel the
// portal's remote client opened, as a tampered browser would, and read what
// the data plane sends back. Received instructions are kept without drawing
// data: only the opcodes of drawing instructions, and the arguments of
// acknowledgements, transfer streams and handshake or error instructions.
import { expect, type Page } from '@playwright/test';
import { encode, parse, typing, type Instruction } from './guac';

const ENDPOINT = '/remote/v1/connect';
/** Opcodes whose arguments are kept (everything else keeps its opcode only). */
const KEEP_ARGS = new Set(['ack', 'clipboard', 'file', 'body', 'filesystem', 'args', 'ready', 'error', 'required', 'name', 'end']);

export interface Closed {
  code: number;
  /** Time in the test process when the page reported the close. */
  at: number;
}

export class RawChannel {
  private received: Instruction[] = [];
  private transferStreams = new Set<string>();
  private width = 0;
  private height = 0;
  private closes: Closed[] = [];
  private socketClosedAt: number | undefined;

  private constructor(
    private readonly page: Page,
    private readonly appId: string,
  ) {}

  /** Prepares page before the launch of application appId (call before openRemote). */
  static async attach(page: Page, appId: string): Promise<RawChannel> {
    const ch = new RawChannel(page, appId);
    await page.exposeFunction('__tourRemoteClosed', (url: string, code: number) => {
      if (url.includes(appId)) ch.closes.push({ code, at: Date.now() });
    });
    await page.addInitScript((endpoint: string) => {
      const w = window as unknown as Record<string, unknown>;
      if (w.__tourRemoteSockets) return;
      const sockets: WebSocket[] = [];
      Object.defineProperty(w, '__tourRemoteSockets', { value: sockets });
      const Native = window.WebSocket;
      class Tracked extends Native {
        constructor(url: string | URL, protocols?: string | string[]) {
          super(url, protocols);
          if (!String(url).includes(endpoint)) return;
          sockets.push(this);
          this.addEventListener('close', (ev) => {
            const report = w.__tourRemoteClosed;
            if (typeof report === 'function') void (report as (u: string, c: number) => Promise<void>)(String(url), ev.code);
          });
        }
      }
      w.WebSocket = Tracked;
    }, ENDPOINT);
    page.on('websocket', (ws) => {
      if (!ws.url().includes(ENDPOINT) || !ws.url().includes(appId)) return;
      // A new channel (a retry of the launch) replaces what the last one brought.
      ch.received = [];
      ch.transferStreams.clear();
      ch.socketClosedAt = undefined;
      ch.closes = [];
      ws.on('framereceived', ({ payload }) => ch.receive(typeof payload === 'string' ? payload : payload.toString('utf8')));
      ws.on('framesent', ({ payload }) => ch.sent(typeof payload === 'string' ? payload : payload.toString('utf8')));
      ws.on('close', () => (ch.socketClosedAt = Date.now()));
    });
    return ch;
  }

  private receive(text: string): void {
    let list: Instruction[];
    try {
      list = parse(text);
    } catch {
      this.received.push({ opcode: '(unparsable)', args: [] });
      return;
    }
    for (const i of list) {
      if (i.opcode === 'clipboard' || i.opcode === 'file') this.transferStreams.add(i.args[0] ?? '');
      const keep = KEEP_ARGS.has(i.opcode) || (i.opcode === 'blob' && this.transferStreams.has(i.args[0] ?? ''));
      this.received.push({ opcode: i.opcode, args: keep ? i.args : i.args.slice(0, 1).filter((a) => a.length < 16) });
    }
  }

  private sent(text: string): void {
    let list: Instruction[];
    try {
      list = parse(text);
    } catch {
      return;
    }
    // The display size the remote client chose (the forged out-of-bounds
    // sizes the features send are ignored).
    for (const i of list) {
      if (i.opcode !== 'size' || i.args.length < 2) continue;
      const w = Number(i.args[0]);
      const h = Number(i.args[1]);
      if (w >= 64 && w <= 8192 && h >= 64 && h <= 8192) [this.width, this.height] = [w, h];
    }
  }

  /** Index of the next received instruction, for since(). */
  mark(): number {
    return this.received.length;
  }

  /** Instructions the server sent after mark. */
  since(mark: number): Instruction[] {
    return this.received.slice(mark);
  }

  /**
   * The close of the channel: the code the page reported (0 until it has)
   * and the earliest time the page or Playwright saw it.
   */
  closed(): Closed | undefined {
    const page = this.closes[0];
    const seen = this.socketClosedAt;
    if (!page) return seen === undefined ? undefined : { code: 0, at: seen };
    return { code: page.code, at: seen === undefined ? page.at : Math.min(seen, page.at) };
  }

  /** Sends raw instruction text on the page's open channel of the application. */
  async send(text: string): Promise<void> {
    await this.page.evaluate(
      ({ endpoint, app, text }) => {
        const list = (window as unknown as { __tourRemoteSockets?: WebSocket[] }).__tourRemoteSockets ?? [];
        const s = list.filter((x) => x.url.includes(endpoint) && x.url.includes(app) && x.readyState === WebSocket.OPEN).pop();
        if (!s) throw new Error('no open IF-7 channel of the application in the page');
        s.send(text);
      },
      { endpoint: ENDPOINT, app: this.appId, text },
    );
  }

  /** Types text on the target with key instructions. */
  async type(text: string): Promise<void> {
    await this.send(typing(text));
  }

  /**
   * Selects most of a terminal's screen with a left-button drag, which makes
   * guacd's terminal copy the selection to the clipboard (SSH, Telnet). The
   * drag stays clear of the terminal's scroll bar on the right.
   */
  async selectScreen(): Promise<void> {
    const w = this.width || 1024;
    const h = this.height || 768;
    const x2 = Math.floor(w * 0.8);
    const y2 = h - 4;
    await this.send(
      encode('mouse', 2, 2, 0) +
        encode('mouse', 2, 2, 1) +
        encode('mouse', Math.floor(x2 / 2), Math.floor(y2 / 2), 1) +
        encode('mouse', x2, y2, 1) +
        encode('mouse', x2, y2, 0),
    );
  }

  /**
   * Proves the display still updates: types a character and erases it at
   * (x, y), then waits for a sync instruction from the server.
   */
  async expectDrawing(x = 20, y = 20, timeout = 20_000): Promise<void> {
    await expect(async () => {
      const m = this.mark();
      await this.send(encode('mouse', x, y, 0) + typing('x') + encode('key', 0xff08, 1) + encode('key', 0xff08, 0));
      await expect.poll(() => this.since(m).some((i) => i.opcode === 'sync'), { timeout: 5_000, intervals: [250] }).toBe(true);
    }, 'the display keeps updating (a typed key brings a sync instruction)').toPass({ timeout, intervals: [1_000] });
  }

  /** Opcodes the server sent after mark, for failure messages (no arguments). */
  opcodes(mark: number): string {
    return [...new Set(this.since(mark).map((i) => i.opcode))].join(' ');
  }
}
