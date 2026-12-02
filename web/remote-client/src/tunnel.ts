// The IF-7 tunnel: a Guacamole tunnel over the ZeroRay remote session
// channel (api/spec/remote-channel.md). It sends the handshake size first,
// keeps the channel alive, answers the recording notice, hands ZeroRay
// control instructions to the embedding code and every other instruction
// to the Guacamole client.

import { encode, endReason, parseMessage, ProtocolError, SUBPROTOCOL, type EndReason } from "./protocol.ts";

export type RecordingMode = "on" | "required";
export type RecordingState = "notice" | "active" | "interrupted";
export type ConnectionStatus = "authorizing" | "waiting" | "connecting" | "connected";

export interface DisplaySize {
  width: number;
  height: number;
  dpi: number;
}

/** Minimal WebSocket surface, so tests can inject a fake. */
export interface SocketLike {
  readonly protocol: string;
  onopen: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onclose: ((ev: { code: number; reason: string }) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  send(data: string): void;
  close(code?: number, reason?: string): void;
}

export type SocketFactory = (url: string, protocol: string) => SocketLike;

export interface TunnelOptions {
  /** The `websocket_url` from the IF-6 launch result. */
  url: string;
  /** Initial display size, read when the socket opens. */
  initialSize: () => DisplaySize;
  /**
   * Called on the recording notice (FR-REC-02). Resolve true to
   * acknowledge; the portal resolves true when the user accepted the notice
   * on the launch page. Resolving false closes the channel.
   */
  onRecordingNotice: (mode: RecordingMode) => Promise<boolean> | boolean;
  onRecordingState?: (mode: RecordingMode, state: RecordingState) => void;
  onStatus?: (status: ConnectionStatus) => void;
  onChannelId?: (id: string) => void;
  /** The channel ended. */
  onEnd?: (reason: EndReason, code: number) => void;
  /** Keepalive period; IF-7 asks for at least every 5 s. */
  keepaliveMs?: number;
  socketFactory?: SocketFactory;
  /** Timer functions, injectable for tests. */
  setInterval?: (fn: () => void, ms: number) => unknown;
  clearInterval?: (h: unknown) => void;
}

const recordingModes = new Set(["on", "required"]);
const recordingStates = new Set(["notice", "active", "interrupted"]);
const statuses = new Set(["authorizing", "waiting", "connecting", "connected"]);

/** Guacamole.Tunnel state values. */
export const TunnelState = { CONNECTING: 0, OPEN: 1, CLOSED: 2, UNSTABLE: 3 } as const;

/**
 * ZeroRayTunnel implements the part of the Guacamole.Tunnel interface
 * that Guacamole.Client uses: connect, disconnect, sendMessage and
 * oninstruction.
 */
export class ZeroRayTunnel {
  state: number = TunnelState.CLOSED;
  uuid: string | null = null;
  receiveTimeout = 15000;
  unstableThreshold = 1500;
  oninstruction: ((opcode: string, args: string[]) => void) | null = null;
  onstatechange: ((state: number) => void) | null = null;
  onerror: ((status: unknown) => void) | null = null;
  onuuid: ((uuid: string) => void) | null = null;

  private socket: SocketLike | null = null;
  private keepalive: unknown = null;
  private ended = false;
  private disconnectSent = false;
  private readonly o: TunnelOptions;

  constructor(options: TunnelOptions) {
    this.o = options;
  }

  setState(state: number): void {
    if (state !== this.state) {
      this.state = state;
      this.onstatechange?.(state);
    }
  }

  setUUID(uuid: string): void {
    this.uuid = uuid;
    this.onuuid?.(uuid);
  }

  isConnected(): boolean {
    return this.state === TunnelState.OPEN || this.state === TunnelState.UNSTABLE;
  }

  /** Opens the channel. The Guacamole connect data is ignored: the browser chooses nothing (IF-7). */
  connect(_data?: string): void {
    const factory: SocketFactory = this.o.socketFactory ?? ((u, p) => new WebSocket(u, p) as unknown as SocketLike);
    this.ended = false;
    this.setState(TunnelState.CONNECTING);
    const s = factory(this.o.url, SUBPROTOCOL);
    this.socket = s;
    s.onopen = () => {
      const size = this.o.initialSize();
      s.send(encode("size", Math.round(size.width), Math.round(size.height), Math.round(size.dpi)));
      this.setState(TunnelState.OPEN);
      const every = this.o.keepaliveMs ?? 4000;
      const si = this.o.setInterval ?? ((fn, ms) => setInterval(fn, ms));
      this.keepalive = si(() => {
        const ts = String(Date.now());
        remember(this.sentPings, ts);
        this.sendRaw(encode("", "ping", ts));
      }, every);
    };
    s.onmessage = (ev) => this.receive(ev.data);
    s.onclose = (ev) => this.end(ev.code);
    s.onerror = () => {
      /* onclose follows */
    };
  }

  /** Ends the session as the user (IF-7 `disconnect`, then close 1000). */
  disconnect(): void {
    if (this.socket && this.state !== TunnelState.CLOSED) {
      // Guacamole.Client.disconnect sends `disconnect` itself before calling
      // this method; send it only once.
      if (!this.disconnectSent) this.sendRaw(encode("disconnect"));
      this.socket.close(1000);
    }
    this.end(1000);
  }

  sendMessage(...elements: unknown[]): void {
    if (!this.isConnected() || elements.length === 0) return;
    const [op, ...args] = elements.map((e) => String(e));
    if (op === "disconnect") {
      if (this.disconnectSent) return;
      this.disconnectSent = true;
    }
    this.sendRaw(encode(op!, ...args));
  }

  private sendRaw(text: string): void {
    try {
      this.socket?.send(text);
    } catch {
      /* the close event reports the failure */
    }
  }

  private receive(data: unknown): void {
    if (typeof data !== "string") {
      this.socket?.close(4400);
      return;
    }
    let instructions;
    try {
      instructions = parseMessage(data);
    } catch (e) {
      if (e instanceof ProtocolError) {
        this.socket?.close(4400);
        return;
      }
      throw e;
    }
    for (const ins of instructions) {
      if (ins.opcode === "") {
        this.internal(ins.args);
      } else if (ins.opcode.startsWith("zeroray-")) {
        void this.control(ins.opcode, ins.args);
      } else {
        this.oninstruction?.(ins.opcode, ins.args);
      }
    }
  }

  private internal(args: string[]): void {
    if (args.length === 1 && this.uuid === null) {
      this.setUUID(args[0]!);
      this.o.onChannelId?.(args[0]!);
    } else if (args[0] === "ping" && args.length === 2) {
      const ts = args[1]!;
      // Our own pings come back as the data plane's answer; a server ping
      // is echoed once (IF-7 section 2.1), and the answer to our echo is
      // not echoed again.
      if (this.sentPings.delete(ts) || this.echoedPings.has(ts)) return;
      remember(this.echoedPings, ts);
      this.sendRaw(encode("", "ping", ts));
    }
  }

  private readonly sentPings = new Set<string>();
  private readonly echoedPings = new Set<string>();

  private async control(opcode: string, args: string[]): Promise<void> {
    switch (opcode) {
      case "zeroray-status":
        if (statuses.has(args[0] ?? "")) this.o.onStatus?.(args[0] as ConnectionStatus);
        return;
      case "zeroray-recording": {
        const [mode, state] = args;
        if (!recordingModes.has(mode ?? "") || !recordingStates.has(state ?? "")) return;
        this.o.onRecordingState?.(mode as RecordingMode, state as RecordingState);
        if (state === "notice") {
          const ok = await this.o.onRecordingNotice(mode as RecordingMode);
          if (ok) this.sendRaw(encode("zeroray-recording-ack", mode!));
          else this.disconnect();
        }
        return;
      }
      default:
      // Unknown control instructions are ignored (IF-7 section 2.2).
    }
  }

  private end(code: number): void {
    if (this.ended) return;
    this.ended = true;
    if (this.keepalive !== null) {
      (this.o.clearInterval ?? ((h) => clearInterval(h as ReturnType<typeof setInterval>)))(this.keepalive);
      this.keepalive = null;
    }
    this.setState(TunnelState.CLOSED);
    this.o.onEnd?.(endReason(code), code);
  }
}

function remember(set: Set<string>, value: string): void {
  set.add(value);
  if (set.size > 32) set.delete(set.values().next().value as string);
}
