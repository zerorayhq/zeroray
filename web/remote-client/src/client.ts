// RemoteClient renders a remote session (RDP, VNC, SSH, telnet) in the
// browser over the IF-7 channel (FR-ACC-03): display with scaling and
// resize, keyboard, mouse and touch, clipboard, file upload and download,
// the credential prompt (FR-ACC-06) and the recording notice and indicator
// state (FR-REC-02). It shows no messages: the embedding UI (WS8 portal)
// shows them for the reasons it reports (FR-UI-01); the only rendered text
// is the on-screen keyboard's key legends.

import * as GuacamoleNS from "guacamole-common-js";
import { ZeroRayTunnel, type ConnectionStatus, type DisplaySize, type RecordingMode, type RecordingState, type SocketFactory } from "./tunnel.ts";
import { reconnectable, type EndReason } from "./protocol.ts";
import {
  answerPrompt,
  collectDownload,
  DEFAULT_MAX_CLIPBOARD_BYTES,
  DEFAULT_MAX_DOWNLOAD_BYTES,
  readClipboard,
  uploadAckHandler,
  type Credentials,
  type InputStreamLike,
  type PromptName,
} from "./streams.ts";
import { buildLayout, type OnScreenKeyboardLayoutId } from "./osk.ts";

// The ESM build exports the namespace as its default export.
const Guacamole: typeof GuacamoleNS = (GuacamoleNS as unknown as { default?: typeof GuacamoleNS }).default ?? GuacamoleNS;

export type { Credentials } from "./streams.ts";

export interface RemoteClientOptions {
  /** Element the display is rendered into; it should be focusable for keyboard input. */
  container: HTMLElement;
  /** `remote.websocket_url` from the IF-6 launch result. */
  url: string;
  /**
   * The recording mode the user already accepted on the launch page; a
   * matching notice is acknowledged without asking again.
   */
  acceptedRecordingMode?: RecordingMode | null;
  /** Asked when a recording notice arrives that was not accepted before. */
  onRecordingNotice?: (mode: RecordingMode) => Promise<boolean> | boolean;
  onRecordingState?: (mode: RecordingMode, state: RecordingState) => void;
  onStatus?: (status: ConnectionStatus) => void;
  /** The session ended; `canReconnect` says whether a retry makes sense. */
  onEnd?: (reason: EndReason, canReconnect: boolean, code: number) => void;
  /** A protocol-level error from the target (Guacamole status code). */
  onTargetError?: (status: number) => void;
  /** The target asks for credentials (prompt mode only). */
  onCredentialsRequired?: (names: PromptName[]) => Promise<Credentials | null>;
  /** Text copied in the remote session (only when clipboard is allowed). */
  onClipboard?: (text: string) => void;
  /**
   * A file downloaded from the remote session (only when file transfer is
   * allowed). `name` is already sanitized (last path segment, no control or
   * bidirectional formatting characters); the embedding UI should still
   * treat it as untrusted text.
   */
  onFile?: (file: Blob, name: string) => void;
  /** A download was refused because it exceeded `maxDownloadBytes`. */
  onDownloadRejected?: (name: string, status: number) => void;
  /** Largest file accepted from the remote session; default 512 MiB. */
  maxDownloadBytes?: number;
  /** Largest clipboard text accepted from the remote session; default 1 MiB. */
  maxClipboardBytes?: number;
  /** An upload was refused or failed (for example, file transfer disabled). */
  onUploadRejected?: (name: string, status: number) => void;
  /** Injectable WebSocket for tests. */
  socketFactory?: SocketFactory;
}

export class RemoteClient {
  private readonly o: RemoteClientOptions;
  private tunnel: ZeroRayTunnel | null = null;
  private client: GuacamoleNS.Client | null = null;
  private keyboard: GuacamoleNS.Keyboard | null = null;
  // Last pointer state sent, so buttons can be released on touchcancel or blur.
  private pointer: GuacamoleNS.Mouse.State | null = null;
  private releaseListeners: (() => void) | null = null;
  private resizeObserver: ResizeObserver | null = null;
  private resizeTimer: ReturnType<typeof setTimeout> | null = null;
  private displayEl: HTMLElement | null = null;
  private osk: GuacamoleNS.OnScreenKeyboard | null = null;
  // Keysyms the on-screen keyboard holds down (sticky modifiers).
  private oskHeld = new Set<number>();
  // Modifier keysyms of the current on-screen keyboard (sticky, kept on release).
  private oskModifiers = new Set<number>();

  constructor(options: RemoteClientOptions) {
    this.o = options;
  }

  private size(): DisplaySize {
    const r = this.o.container.getBoundingClientRect();
    const clamp = (n: number) => Math.min(8192, Math.max(64, Math.floor(n)));
    const dpi = Math.min(480, Math.max(48, Math.round(96 * (window.devicePixelRatio || 1))));
    return { width: clamp(r.width), height: clamp(r.height), dpi };
  }

  /** Opens the session. */
  connect(): void {
    this.cleanup();
    const o = this.o;
    const tunnel = new ZeroRayTunnel({
      url: o.url,
      initialSize: () => this.size(),
      onRecordingNotice: (mode) => (o.acceptedRecordingMode === mode ? true : (o.onRecordingNotice?.(mode) ?? false)),
      ...(o.onRecordingState ? { onRecordingState: o.onRecordingState } : {}),
      ...(o.onStatus ? { onStatus: o.onStatus } : {}),
      ...(o.socketFactory ? { socketFactory: o.socketFactory } : {}),
      onEnd: (reason, code) => {
        this.cleanup();
        o.onEnd?.(reason, reconnectable(reason), code);
      },
    });
    this.tunnel = tunnel;
    const client = new Guacamole.Client(tunnel as unknown as GuacamoleNS.Tunnel);
    this.client = client;

    const display = client.getDisplay();
    const el = display.getElement();
    this.displayEl = el;
    o.container.appendChild(el);
    display.onresize = () => this.fit();

    client.onerror = (status) => o.onTargetError?.(status.code);
    client.onclipboard = (stream, mimetype) => this.receiveClipboard(stream, mimetype);
    client.onfile = (stream, mimetype, name) => this.receiveFile(stream, mimetype, name);
    client.onrequired = (names) => void this.answerRequired(names);

    const sendPointer = (e: unknown) => {
      const state = (e as { state: GuacamoleNS.Mouse.State }).state;
      this.pointer = state;
      client.sendMouseState(state, true);
    };
    const mouse = new Guacamole.Mouse(el);
    mouse.onEach(["mousedown", "mousemove", "mouseup"], sendPointer);
    const touch = new Guacamole.Mouse.Touchscreen(el);
    touch.onEach(["mousedown", "mousemove", "mouseup"], sendPointer);
    const keyboard = new Guacamole.Keyboard(o.container);
    keyboard.onkeydown = (keysym) => {
      client.sendKeyEvent(1, keysym);
    };
    keyboard.onkeyup = (keysym) => {
      client.sendKeyEvent(0, keysym);
    };
    this.keyboard = keyboard;

    // Release held keys and buttons when focus leaves the page or a touch
    // is cancelled, so no key (Alt, Cmd) or button stays held on the target.
    const releaseAll = () => this.releaseInput();
    const onVisibility = () => {
      if (document.visibilityState === "hidden") releaseAll();
    };
    window.addEventListener("blur", releaseAll);
    document.addEventListener("visibilitychange", onVisibility);
    el.addEventListener("touchcancel", releaseAll);
    this.releaseListeners = () => {
      window.removeEventListener("blur", releaseAll);
      document.removeEventListener("visibilitychange", onVisibility);
      el.removeEventListener("touchcancel", releaseAll);
    };

    if (typeof ResizeObserver !== "undefined") {
      this.resizeObserver = new ResizeObserver(() => this.scheduleResize());
      this.resizeObserver.observe(o.container);
    }
    client.connect("");
  }

  /** Ends the session as the user (close 1000). */
  disconnect(): void {
    // Guacamole.Client.disconnect sends `disconnect` and closes the tunnel.
    if (this.client) this.client.disconnect();
    else this.tunnel?.disconnect();
    this.cleanup();
  }

  /** Sends text to the remote clipboard; dropped by the gateway when clipboard is off (FR-ACC-05). */
  sendClipboard(text: string): void {
    if (!this.client) return;
    const stream = this.client.createClipboardStream("text/plain");
    const w = new Guacamole.StringWriter(stream);
    w.sendText(text);
    w.sendEnd();
  }

  /** Uploads a file into the remote session (RDP drive or SSH SFTP). */
  upload(file: File): void {
    if (!this.client) return;
    const stream = this.client.createFileStream(file.type || "application/octet-stream", file.name);
    const w = new Guacamole.BlobWriter(stream);
    w.onack = uploadAckHandler(file.name, this.o.onUploadRejected);
    w.oncomplete = () => w.sendEnd();
    w.sendBlob(file);
  }

  /**
   * Creates the on-screen keyboard for touch devices and returns its
   * element; the embedding UI places it and calls `resizeKeyboard` when its
   * width changes. Styles: `@zeroray/remote-client/osk.css`. Calling it
   * again replaces the previous keyboard.
   */
  showKeyboard(layout: OnScreenKeyboardLayoutId, width: number): HTMLElement {
    this.hideKeyboard();
    const spec = buildLayout(layout);
    this.oskModifiers = new Set(Object.values(spec.keys).flat().filter((k) => k.modifier).map((k) => k.keysym));
    const osk = new Guacamole.OnScreenKeyboard(spec as unknown as GuacamoleNS.OnScreenKeyboard.Layout);
    osk.onkeydown = (keysym) => {
      this.oskHeld.add(keysym);
      this.client?.sendKeyEvent(1, keysym);
    };
    osk.onkeyup = (keysym) => {
      this.oskHeld.delete(keysym);
      this.client?.sendKeyEvent(0, keysym);
    };
    osk.resize(width);
    this.osk = osk;
    // A cancelled touch never delivers the key's touchend: release the
    // keys it holds, but keep sticky modifiers the user toggled on.
    osk.getElement().addEventListener("touchcancel", () => this.releaseOskKeys());
    // A pointer and touch aid; assistive technology uses the system keyboard.
    osk.getElement().setAttribute("aria-hidden", "true");
    return osk.getElement();
  }

  /** Resizes the on-screen keyboard to `width` pixels. */
  resizeKeyboard(width: number): void {
    this.osk?.resize(width);
  }

  /** Removes the on-screen keyboard; held modifiers are released. */
  hideKeyboard(): void {
    const osk = this.osk;
    if (!osk) return;
    this.osk = null;
    osk.onkeydown = null;
    osk.onkeyup = null;
    for (const keysym of this.oskHeld) this.client?.sendKeyEvent(0, keysym);
    this.oskHeld.clear();
    osk.getElement().remove();
  }

  /** Sends Ctrl+Alt+Delete (keysyms Control_L, Alt_L, Delete). */
  sendCtrlAltDelete(): void {
    const c = this.client;
    if (!c) return;
    for (const k of [0xffe3, 0xffe9, 0xffff]) c.sendKeyEvent(1, k);
    for (const k of [0xffff, 0xffe9, 0xffe3]) c.sendKeyEvent(0, k);
  }

  private receiveClipboard(stream: GuacamoleNS.InputStream, mimetype: string): void {
    readClipboard(stream as unknown as InputStreamLike, mimetype, (text) => this.o.onClipboard?.(text), this.o.maxClipboardBytes ?? DEFAULT_MAX_CLIPBOARD_BYTES);
  }

  private receiveFile(stream: GuacamoleNS.InputStream, mimetype: string, name: string): void {
    collectDownload(
      stream as unknown as InputStreamLike,
      mimetype,
      name,
      this.o.maxDownloadBytes ?? DEFAULT_MAX_DOWNLOAD_BYTES,
      (file, safeName) => this.o.onFile?.(file, safeName),
      this.o.onDownloadRejected,
    );
  }

  private async answerRequired(names: string[]): Promise<void> {
    const c = this.client;
    if (!c) return;
    await answerPrompt(
      names,
      this.o.onCredentialsRequired,
      (name, value) => {
        const w = new Guacamole.StringWriter(c.createArgumentValueStream("text/plain", name));
        w.sendText(value);
        w.sendEnd();
      },
      () => this.disconnect(),
    );
  }

  private fit(): void {
    const c = this.client;
    if (!c) return;
    const d = c.getDisplay();
    const w = d.getWidth();
    const h = d.getHeight();
    if (!w || !h) return;
    const r = this.o.container.getBoundingClientRect();
    d.scale(Math.min(r.width / w, r.height / h, 1) || 1);
  }

  private scheduleResize(): void {
    if (this.resizeTimer) clearTimeout(this.resizeTimer);
    this.resizeTimer = setTimeout(() => {
      const s = this.size();
      this.client?.sendSize(s.width, s.height);
      this.fit();
    }, 250);
  }

  /** Releases keys the on-screen keyboard holds, except toggled modifiers. */
  private releaseOskKeys(): void {
    for (const keysym of [...this.oskHeld]) {
      if (this.oskModifiers.has(keysym)) continue;
      this.oskHeld.delete(keysym);
      this.client?.sendKeyEvent(0, keysym);
    }
  }

  /** Releases every held key and pointer button on the target. */
  private releaseInput(): void {
    this.releaseOskKeys();
    // reset() calls onkeyup for each pressed key, so the handlers must
    // still be attached.
    this.keyboard?.reset();
    const p = this.pointer;
    if (p && this.client && (p.left || p.middle || p.right)) {
      const released = new Guacamole.Mouse.State(p.x, p.y, false, false, false, false, false);
      this.pointer = released;
      this.client.sendMouseState(released, true);
    }
  }

  private cleanup(): void {
    this.hideKeyboard();
    this.releaseListeners?.();
    this.releaseListeners = null;
    if (this.keyboard) {
      this.releaseInput();
      this.keyboard.onkeydown = null;
      this.keyboard.onkeyup = null;
      this.keyboard = null;
    }
    this.pointer = null;
    this.resizeObserver?.disconnect();
    this.resizeObserver = null;
    if (this.resizeTimer) clearTimeout(this.resizeTimer);
    this.resizeTimer = null;
    this.displayEl?.remove();
    this.displayEl = null;
    this.client = null;
    this.tunnel = null;
  }
}
