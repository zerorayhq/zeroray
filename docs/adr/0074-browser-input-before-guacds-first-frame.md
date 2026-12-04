# ADR-0074: Browser input before guacd's first frame

- **Status:** accepted
- **Date:** 2026-12-04
- **Workstream:** WS6 (remote access gateway), with WS0 (end-to-end diagnostics)
- **Issue:** #154 (release blocker of v0.1.0, #155)

## Context

The browser flow B on k3d failed now and then on the VNC target: the IF-7 channel reached
`zeroray-status connected`, but guacd never sent a `sync`, and the browser waited until the test gave up. guacd's
log showed the same short pattern every time: `Creating new client for protocol "vnc"`, `User ... joined`, and
0.35 to 0.5 seconds later `Connection ... removed`, with nothing in between. A working VNC session logs
`Graphical updates will be encoded using N worker thread(s)` at that point, which comes from the display that
guacd creates after the RFB handshake with the target.

The cause is in guacd 1.6.0, not in the target or the network. guacd installs a user's `size` and `mouse`
handlers when the user joins, but its VNC plugin creates the libvncclient client and the display render thread
only after the RFB handshake with the target has finished:

- `guac_vnc_user_size_handler` calls `guac_vnc_display_set_size(vnc_client->rfb_client, ...)`, which reads the
  client data of a NULL `rfbClient`;
- `guac_vnc_user_mouse_handler` calls `guac_display_render_thread_notify_user_moved_mouse` with a NULL render
  thread.

Either one kills the connection process with SIGSEGV. The kernel logs it
(`guacd[...]: segfault at 57c80 ... in libvncclient.so.0.9.15`), guacd does not. `@zeroray/remote-client` sends a
`size` 250 ms after it opens the channel (the first callback of its `ResizeObserver`), so every run in which the
VNC target needed a little longer than that for the RFB handshake (a loaded CI runner) lost the session, and the
retry in the same run usually lost it again. Sending a second `size` right behind the initial size reproduces it
on every attempt with the stock `guacamole/guacd:1.6.0` image and the sample VNC target.

guacd's parent then kept the ray's connection open: its I/O thread for a user ends only when a write towards the
dead connection process fails, and nothing more came from the browser, because the client's keep-alive `nop` is
scheduled only when a Guacamole instruction arrives. So the session neither drew nor ended.

The specification says that the ray relays the running session (section 5.6, IF-7 section 3 step 8) and is
silent on input that arrives before the target connection is up.

## Decision

1. **Resize and pointer input wait for the first frame.** After `ready`, the ray forwards browser instructions to
   guacd through a gate that stays closed until guacd's first `sync`. While it is closed, the ray keeps only the
   latest `size` and sends it right after that `sync`, and drops `mouse` and `touch` (nothing is on screen to
   point at yet). Every other instruction passes at once, so a credential prompt (`required`, answered with `argv`
   streams) and keys still work before the first frame. The gate applies to all protocols: the behaviour is the
   same for the user, and no protocol needs a resize or a pointer event before it draws.
2. **Liveness probe until the first frame.** Until the first `sync`, the ray writes a `nop` to guacd every second.
   If guacd's connection process has died, guacd's parent fails to pass the `nop` on and closes the ray's
   connection.
3. **A silent end before the first frame is an error.** When guacd closes the connection before its first frame
   without an `error` instruction and without a `disconnect` from guacd or the browser, the ray sends the browser `error` with status 512 (`Server error`) before the
   stream closes and logs `remote: guacd ended the session before the first frame ...` with the elapsed time. The
   ray also logs `remote: first frame from guacd` with the time from `ready` to the first frame.
4. **Kernel crash reports in the end-to-end diagnostics.** `ci/scripts/k3d-diagnostics.sh` saves the kernel's
   segfault, trap and OOM reports (`kernel-crashes.txt`) and prints them with the remote-access summary, because
   guacd does not log the crash of a connection process.

## Consequences

- Flow B no longer depends on how fast a target answers the RFB handshake. The opt-in real-guacd test
  (`internal/ray/remote`, `TestRealGuacdFirstSync_FR_ACC_03_FR_ACC_06`) sends the early resize and pointer input
  that used to crash guacd.
- A browser resize during the connection phase takes effect with the first frame instead of being sent into the
  handshake window. Pointer movement before the first frame is lost, which the user cannot notice.
- The data plane records browser input before it relays it to the ray (IF-7 section 3 step 8), so a recording
  may contain pointer input from before the first frame that the ray dropped; this adds to the recording and
  hides nothing.
- If a connection process of guacd crashes for another reason before it draws, the browser gets an error within
  about a second instead of a session that never draws, and the job log of the end-to-end run shows the crash.
- The guacd bug should be reported upstream; once a guacd release checks for a missing client and render thread,
  the gate is still harmless and can stay.
