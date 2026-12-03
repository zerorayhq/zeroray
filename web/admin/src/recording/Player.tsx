// The recording player of the admin UI (FR-REC-04, section 5.12): each
// playback start calls POST /recordings/{id}:replay, which writes the
// admin.replay audit entry and returns a replay token, then loads the
// decrypted recording from GET /recordings/{id}/stream with that token in
// the Zeroray-Replay-Token header, and plays it on a canvas with play,
// pause, seek and speed control.
//
// Issue #49 adds an event timeline derived from the recording (events.ts)
// with jumps to the previous and next event, skipping of idle periods,
// keyboard shortcuts, a start offset (the ?t= link parameter) and a link to
// the current position. Loading still needs an explicit click, so following
// a link never starts an audited replay on its own.
import { useCallback, useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { Alert, Button, SelectField, Spinner, api, isApiError, requestRaw, resourcePath } from "@zeroray/ui-kit";
import type { admin } from "@zeroray/api";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { MessageKey } from "../i18n/catalog.ts";
import { Link } from "../components/Link.tsx";
import { frameAt, formatDuration, parseRecording, type ParsedRecording } from "./parse.ts";
import { applyFrames } from "./playback.ts";
import { RecordingRenderer } from "./renderer.ts";
import { currentEventIndex, deriveEvents, idleSkipTarget, MAX_EVENTS, nextEvent, previousEvent, type TimelineEvent } from "./events.ts";
import { recordingHref } from "./links.ts";

const speeds = ["0.5", "1", "2", "4", "8"] as const;
/** Arrow keys move the position by this much. */
const STEP_MS = 5_000;

type RecordingReplay = admin.components["schemas"]["RecordingReplay"];

export function Player({ recordingId, startAt }: { recordingId: string; startAt?: number | null }) {
  const { t } = useI18n();
  const canvas = useRef<HTMLCanvasElement>(null);
  const renderer = useRef<RecordingRenderer | null>(null);
  const [recording, setRecording] = useState<ParsedRecording | null>(null);
  const [state, setState] = useState<"idle" | "loading" | "ready" | "error">("idle");
  const [errorStatus, setErrorStatus] = useState<number>(0);
  const [playing, setPlaying] = useState(false);
  const [position, setPosition] = useState(0);
  const [speed, setSpeed] = useState<(typeof speeds)[number]>("1");
  const [skipIdle, setSkipIdle] = useState(false);
  const [renderFailed, setRenderFailed] = useState(false);
  const applied = useRef(-1);
  const busy = useRef<Promise<void>>(Promise.resolve());
  const clock = useRef<{ start: number; base: number } | null>(null);
  const shortcutsId = useId();
  const timeline = useMemo(() => (recording ? deriveEvents(recording) : { events: [], shortened: false }), [recording]);
  const events = timeline.events;

  const load = async () => {
    setState("loading");
    try {
      const replay = await api.post<RecordingReplay>(resourcePath("/recordings", recordingId, ":replay"));
      const r = await requestRaw("GET", resourcePath("/recordings", recordingId, "/stream"), "application/octet-stream", {
        "Zeroray-Replay-Token": replay.data.token,
      });
      const parsed = parseRecording(await r.text());
      setRecording(parsed);
      setState("ready");
    } catch (e) {
      setErrorStatus(isApiError(e) ? e.status : 0);
      setState("error");
    }
  };

  useEffect(() => {
    if (state === "ready" && canvas.current && !renderer.current && recording) {
      renderer.current = new RecordingRenderer(canvas.current);
      void seek(Math.min(Math.max(0, startAt ?? 0), recording.duration));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state]);

  /** Applies frames up to and including index `to`, in order. */
  const applyTo = useCallback(
    (to: number) => {
      const rec = recording;
      const r = renderer.current;
      if (!rec || !r) return busy.current;
      busy.current = busy.current
        .then(async () => {
          if (to < applied.current) {
            // reset() presents the cleared display.
            r.reset();
            applied.current = -1;
          }
          await applyFrames(rec.frames, applied.current, to, r, (i) => {
            applied.current = i;
          });
          if (r.exceeded) setRenderFailed(true);
        })
        // A recording is untrusted input: a rendering error must not stop
        // the chain (later seeks still work) and is shown to the user.
        .catch(() => {
          applied.current = Math.max(applied.current, to);
          setRenderFailed(true);
        });
      return busy.current;
    },
    [recording],
  );

  const seek = useCallback(
    async (offset: number) => {
      if (!recording) return;
      const target = Math.min(Math.max(0, offset), recording.duration);
      setPosition(target);
      if (clock.current) clock.current = { start: performance.now(), base: target };
      await applyTo(frameAt(recording.frames, target));
    },
    [recording, applyTo],
  );

  // The memoised event list and marks jump through a ref, so they need not
  // re-render when seek changes identity.
  const seekRef = useRef(seek);
  seekRef.current = seek;

  useEffect(() => {
    if (!playing || !recording) return;
    let raf = 0;
    clock.current = { start: performance.now(), base: position >= recording.duration ? 0 : position };
    if (position >= recording.duration) void seek(0);
    const tick = (now: number) => {
      const c = clock.current;
      if (!c) return;
      let pos = Math.min(recording.duration, c.base + (now - c.start) * Number(speed));
      if (skipIdle) {
        const skipTo = idleSkipTarget(events, pos);
        if (skipTo !== null) {
          pos = Math.min(recording.duration, skipTo);
          clock.current = { start: now, base: pos };
        }
      }
      setPosition(pos);
      void applyTo(frameAt(recording.frames, pos));
      if (pos >= recording.duration) {
        setPlaying(false);
        return;
      }
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => {
      cancelAnimationFrame(raf);
      clock.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [playing, speed, recording, skipIdle]);

  const jump = (e: TimelineEvent | null) => {
    if (e) void seekRef.current(e.offset);
  };

  const duration = recording?.duration ?? 0;
  const current = currentEventIndex(events, position);
  // Rendered once per recording (and per current event for the list), not
  // on every animation frame of the playback.
  const marks = useMemo(
    () =>
      duration > 0
        ? events.map((e, i) => (
            <span
              key={`${e.offset}-${e.kind}-${i}`}
              className={`player-mark player-mark-${e.kind}`}
              style={{ left: `${(e.offset / duration) * 100}%` }}
              title={`${formatDuration(e.offset)} ${eventLabel(t, e)}`}
              onClick={() => void seekRef.current(e.offset)}
            />
          ))
        : null,
    [events, duration, t],
  );
  const eventList = useMemo(
    () =>
      events.map((e, i) => (
        <li key={`${e.offset}-${e.kind}-${i}`}>
          <button
            type="button"
            className={`player-event${i === current ? " player-event-current" : ""}`}
            aria-current={i === current ? "true" : undefined}
            onClick={() => void seekRef.current(e.offset)}
            data-testid="player-event"
            data-kind={e.kind}
            data-offset={e.offset}
          >
            <span className="player-event-time">{formatDuration(e.offset)}</span> <span>{eventLabel(t, e)}</span>
          </button>
        </li>
      )),
    [events, current, t],
  );

  // Shortcuts on the player region. Form controls keep their own keys
  // (the seek slider already moves with the arrows, buttons click on Space).
  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (!recording || e.altKey || e.ctrlKey || e.metaKey) return;
    const target = e.target as HTMLElement;
    if (target.closest("input, select, textarea")) return;
    const onControl = target.closest("button, a") !== null;
    switch (e.key) {
      case " ":
      case "k":
        if (onControl && e.key === " ") return;
        setPlaying((p) => !p);
        break;
      case "ArrowLeft":
        if (e.shiftKey) jump(previousEvent(events, position));
        else void seek(position - STEP_MS);
        break;
      case "ArrowRight":
        if (e.shiftKey) jump(nextEvent(events, position));
        else void seek(position + STEP_MS);
        break;
      case "Home":
        void seek(0);
        break;
      case "End":
        void seek(recording.duration);
        break;
      default:
        return;
    }
    e.preventDefault();
  };

  if (state === "idle") {
    return (
      <div className="player" data-testid="player">
        <p className="muted">{t("recording.replayAudited")}</p>
        {startAt ? (
          <p className="muted" data-testid="player-start-at">
            {t("recording.startsAt", { time: formatDuration(startAt) })}
          </p>
        ) : null}
        <Button variant="primary" onClick={() => void load()} data-testid="replay-start">
          {t("recording.replay")}
        </Button>
      </div>
    );
  }
  if (state === "loading") return <Spinner label={t("recording.loading")} />;
  if (state === "error") {
    return (
      <Alert tone="danger" title={t(errorStatus === 409 ? "recording.integrityFailed" : "recording.loadFailed")} testId="replay-error">
        <p>{t("error.statusCode", { status: errorStatus })}</p>
      </Alert>
    );
  }
  return (
    <div className="player" data-testid="player">
      {renderFailed ? <Alert tone="warning" title={t("recording.renderFailed")} testId="replay-render-failed" /> : null}
      <div className="player-region" role="group" tabIndex={0} aria-label={t("recording.playerRegion")} aria-describedby={shortcutsId} onKeyDown={onKeyDown} data-testid="player-region">
        <canvas ref={canvas} className="player-canvas" role="img" aria-label={t("recording.canvas")} data-testid="player-canvas" />
        <div className="player-controls">
          <Button variant="primary" onClick={() => setPlaying((p) => !p)} data-testid="player-play">
            {playing ? t("recording.pause") : t("recording.play")}
          </Button>
          <Button onClick={() => jump(previousEvent(events, position))} data-testid="player-prev-event">
            {t("recording.previousEvent")}
          </Button>
          <Button onClick={() => jump(nextEvent(events, position))} data-testid="player-next-event">
            {t("recording.nextEvent")}
          </Button>
          <div className="player-seek">
            {/* Event marks for pointer users; keyboard and screen reader users use the event list below. */}
            <div className="player-marks" aria-hidden="true">
              {marks}
            </div>
            <label className="player-seek-label">
              <span className="ok-visually-hidden">{t("recording.position")}</span>
              <input
                type="range"
                min={0}
                max={duration}
                step={100}
                value={Math.round(position)}
                aria-valuetext={`${formatDuration(position)} / ${formatDuration(duration)}`}
                onChange={(e) => void seek(Number(e.target.value))}
                data-testid="player-seek"
              />
            </label>
          </div>
          <span className="player-time" data-testid="player-time">
            {formatDuration(position)} / {formatDuration(duration)}
          </span>
          <SelectField label={t("recording.speed")} value={speed} onChange={(v) => setSpeed((speeds as readonly string[]).includes(v) ? (v as (typeof speeds)[number]) : "1")} options={speeds.map((s) => ({ value: s, label: t("recording.speedValue", { speed: s }) }))} testId="player-speed" />
          <label className="player-check">
            <input type="checkbox" checked={skipIdle} onChange={(e) => setSkipIdle(e.target.checked)} data-testid="player-skip-idle" />
            {t("recording.skipIdle")}
          </label>
        </div>
        <p className="muted player-shortcuts" id={shortcutsId}>
          {t("recording.shortcuts")}
        </p>
      </div>
      <p className="player-position-link">
        <Link href={recordingHref(recordingId, Math.floor(position / 1000))} data-testid="player-position-link">
          {t("recording.linkHere", { time: formatDuration(position) })}
        </Link>
      </p>
      <section className="player-events" aria-labelledby={`${shortcutsId}-events`}>
        <h3 id={`${shortcutsId}-events`}>{t("recording.events")}</h3>
        {timeline.shortened ? (
          <p className="muted" data-testid="player-events-shortened">
            {t("recording.eventsShortened", { max: MAX_EVENTS })}
          </p>
        ) : null}
        <ol className="player-event-list" data-testid="player-events">
          {eventList}
        </ol>
      </section>
      {recording?.end ? <p className="muted">{t("recording.endReason", { reason: recording.end.reason })}</p> : null}
    </div>
  );
}

function eventLabel(t: (key: MessageKey, params?: Record<string, string | number>) => string, e: TimelineEvent): string {
  const key = `recording.event.${e.kind}` as MessageKey;
  switch (e.kind) {
    case "idle":
      return t(key, { duration: formatDuration(e.duration ?? 0) });
    case "resize":
    case "file":
    case "error":
      return t(key, { detail: e.detail ?? "" });
    case "end":
      return e.detail ? t("recording.event.endReason", { reason: e.detail }) : t(key);
    default:
      return t(key);
  }
}
