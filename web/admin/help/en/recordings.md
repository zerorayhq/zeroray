# Recordings

Sessions to RDP, VNC, SSH and telnet applications are recorded when the application's recording mode asks for it.

## Finding a recording

- Filter by application, user ID, session ID and time range, then choose **Apply filters**. **Reset** shows all recordings again.
- The filters are part of the page address: bookmark or share a filtered list, and use the browser's back button to return to an earlier search.
- In the list, select a user or an application to show only their recordings.
- From an audit log entry, **Open recording** goes straight to the recording of that session, at the moment of the entry.

## Playback

- **Start replay** loads the recording. Following a link never starts a replay on its own.
- Pause, seek with the slider and change the speed (0.5× to 8×).
- **Events** lists moments found in the recording: session start and end, screen size changes, keyboard input, mouse clicks, clipboard and file transfers, errors and periods without activity. Select an event to jump to it, or use **Previous event** and **Next event**. Typed text is not shown in the list.
- **Skip idle periods** jumps over stretches of 10 seconds or more without screen changes or input.
- Keyboard, with the player focused: Space or K plays or pauses, the Left and Right arrows move 5 seconds, Shift with an arrow jumps to the previous or next event, Home and End go to the start and the end.
- **Link to this position** gives an address that opens the recording at the current time.

## Audit trail

- **Related** links to the session's audit events during the recording, to all events of the session, to the replays and exports of this recording and to the event that anchors its integrity.

## Rules

- **Export** downloads the recording file.
- Every replay and export is audited. Only Auditors and System Administrators can open recordings.
- Recordings are deleted automatically after the retention period (90 days by default); manual deletion is audited.
