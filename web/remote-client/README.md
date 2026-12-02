# @zeroray/remote-client (WS6)

The HTML5 remote session client (specification section 5.6, FR-ACC-03): it renders RDP, VNC, SSH and telnet
sessions over the IF-7 remote session channel (`api/spec/remote-channel.md`), built on
`guacamole-common-js` for display, input and streams.

- `src/protocol.ts`: IF-7 codec (lengths in code points, unlike the stock Guacamole tunnels), close codes and
  the end reasons the embedding UI translates.
- `src/tunnel.ts`: `ZeroRayTunnel`, the Guacamole tunnel over IF-7: handshake size first, keepalive every
  4 seconds, channel ID, recording notice acknowledgement (FR-REC-02), status and recording state callbacks.
- `src/client.ts`: `RemoteClient`: display with fit-to-container scaling and resize, keyboard, mouse and touch,
  clipboard (FR-ACC-05), file upload and download, credential prompt answers (FR-ACC-06), Ctrl+Alt+Delete.
- `src/osk.ts`, `src/osk.css`: on-screen keyboard layouts for touch devices, English (US) and German,
  built from our own row tables. `client.showKeyboard("de-de", width)` returns the element; modifiers are
  sticky and are released when the keyboard is hidden or the session ends.
- `src/streams.ts`: the stream logic `RemoteClient` uses, without DOM dependencies so it is unit tested:
  credential prompt filtering, clipboard and download readers with size caps (1 MiB clipboard text and
  512 MiB per file by default, refused with status `CLIENT_OVERRUN`), upload refusal reporting and download
  file name sanitizing.

The package shows no messages (FR-UI-01): the portal (WS8) owns the UI, the messages for each `EndReason`,
the credential dialog and the recording indicator. The only text it renders is the on-screen keyboard's key
legends, which follow the chosen layout (for example "Strg" and "Entf" on the German layout).

## Use in the portal

```ts
import { RemoteClient } from "@zeroray/remote-client";

const client = new RemoteClient({
  container: stageElement,                       // focusable element (tabindex="0")
  url: launch.remote.websocket_url,              // IF-6 launch result
  acceptedRecordingMode: acceptedOnLaunchPage,   // "on" | "required" | null
  onRecordingState: (mode, state) => showIndicator(mode, state),
  onStatus: (s) => setStatus(s),
  onEnd: (reason, canReconnect) => showEnd(t(`remote.end.${reason}`), canReconnect),
  onCredentialsRequired: (names) => askCredentials(names),
  onClipboard: (text) => navigator.clipboard.writeText(text),
  onFile: (blob, name) => offerDownload(blob, name),        // name is sanitized, still untrusted text
  onDownloadRejected: (name) => showError("download_too_large", name),
  onUploadRejected: (name) => showError("upload_refused", name),
});
client.connect();
```

## Commands

```sh
npm ci
npm run check   # type check and unit tests (node --test)
```

Download names come from the remote session. The client keeps only the last path segment and removes
control, bidirectional formatting and file-system-reserved characters, but the portal must still render
the name as text (never as HTML) and use it only as the suggested `download` attribute.

## On-screen keyboard

- Modifiers (Shift, Ctrl/Strg, Alt, Alt Gr) are sticky: a tap latches them until the next tap, and a latched
  modifier is highlighted with the accent color and an outline. Hiding the keyboard, leaving the page and the
  session end release them.
- The German layout sends `^`, `´` and `` ` `` as their own keysyms. A target with a German keymap may treat
  them as dead keys, so the next character combines with them, as on a physical German keyboard.
- The keyboard element is `aria-hidden`: it is a pointer and touch aid. Assistive technology types through
  the system keyboard, which reaches the session through the focused container.

## Dependencies

- `guacamole-common-js` 1.5.0, Apache-2.0: the npm build of Apache Guacamole's JavaScript client (the
  official sources concatenated into ESM and CJS bundles). It is used only through `Guacamole.Client`, the
  display, input and stream classes; the tunnels it ships are not used.
- `@types/guacamole-common-js` (MIT), development only.

The npm package is a community repackaging of the Apache sources, so the lockfile pins its integrity hash.
The portal bundle must ship the Apache-2.0 license and NOTICE of Apache Guacamole.

Not yet included: the four-browser Playwright suite, which
needs the data plane and ray wiring and the sample targets (#104).
