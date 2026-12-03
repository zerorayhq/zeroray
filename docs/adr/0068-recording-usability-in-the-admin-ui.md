# ADR-0068: Recording usability in the admin UI

- **Status:** proposed
- **Date:** 2026-12-03
- **Workstream:** WS7 (admin UI)
- **Issue:** #49

## Context

FR-REC-04 asks that Auditors and System Administrators can search recordings by user, application and time
and replay them in the admin UI. Issue #49 asks for three improvements: finding a recording, playback
controls (seek, speed, jump to events) and links from audit events to the matching recording. The
specification (sections 5.8, 5.12, IF-1, IF-8, IF-10) does not say how filtered lists are addressed, where
the events of a recording come from, or how an audit event finds its recording. `GET /recordings` already
filters by `user_id`, `application_id`, `session_id`, `from` and `to`; there is no endpoint that lists users
and no free-text search on recordings.

## Decision

1. **Filters in the URL.** Every list page of the admin UI keeps its filters in the query string, with the
   API parameter names and values (RFC 3339 for times). Applying filters pushes a history entry, so a
   filtered list can be linked to, reloaded and left with the back button. A filter with an initial value
   that the user cleared is written as an empty parameter. ID filters are checked for UUID syntax in the
   browser, so no request with an invalid `ResourceId` reaches the API.
2. **Events derived in the browser.** The player derives its event timeline from the IF-10 file it already
   loads: session start and end (with the end reason), changes of the default layer's size, bursts of
   browser `key` presses and mouse clicks (a new burst after 2 seconds without input), server `clipboard`
   and `file` streams, `error` instructions, and idle periods of at least 10 seconds without any
   instruction other than `sync` or `nop`. Typed keys are never shown, because keystrokes can include
   passwords typed on the target. At most 1,000 events are kept. No API or recording format change is
   needed.
3. **Start offset.** `/recordings/{id}?t=<seconds>` opens the player at that offset. Following such a link
   never starts a replay: the audited `POST /recordings/{id}:replay` still needs the explicit click.
4. **Audit event to recording.** An audit event names its recording in `details.recording_id`
   (`access.recording_start`, `access.recording_end`) or as a target of type `recording` (`admin.replay`,
   `admin.export`, `admin.delete`, `system.recording_delete`). Otherwise the UI lists the recordings of
   the event's `session_id` and picks the one whose time span contains the event time, with `?t=` set to
   the event's offset; with no or several candidates it links to the session's filtered recordings list.
   These links show only for roles that may open recordings (FR-REC-04).
5. **Recording to audit trail.** A recording links to the audit log filtered by its session and time span,
   by its session, by `target_id` (its replays, exports and deletion) and to the event that anchors its
   integrity.

## Consequences

- Links between the audit log, sessions and recordings work without contract changes.
- Searching recordings by user name instead of user ID would need an addition to IF-1 (a `q` parameter on
  `GET /recordings` or a user directory endpoint); the UI offers filtering by clicking a user in the list
  until then.
- If IF-8 later puts `recording_id` on more events, rule 4 picks it up without UI changes.
- Revisit rule 2 if the data plane starts recording channel events (for example file transfer names from
  the browser side) in IF-10.
