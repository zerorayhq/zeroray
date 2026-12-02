// The recording player of the admin UI (FR-REC-04, section 5.12): each
// playback start calls POST /recordings/{id}:replay, which writes the
// admin.replay audit entry and returns a replay token, then loads the
// decrypted recording from GET /recordings/{id}/stream with that token in
// the Zeroray-Replay-Token header, and plays it on a canvas with play,
// pause, seek and speed control.
import { useCallback, useEffect, useRef, useState } from "react";
import { Alert, Button, SelectField, Spinner, api, isApiError, requestRaw, resourcePath } from "@zeroray/ui-kit";
import type { admin } from "@zeroray/api";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { frameAt, formatDuration, parseRecording, type ParsedRecording } from "./parse.ts";
import { applyFrames } from "./playback.ts";
import { RecordingRenderer } from "./renderer.ts";

const speeds = ["0.5", "1", "2", "4", "8"] as const;

type RecordingReplay = admin.components["schemas"]["RecordingReplay"];

export function Player({ recordingId }: { recordingId: string }) {
  const { t } = useI18n();
  const canvas = useRef<HTMLCanvasElement>(null);
  const renderer = useRef<RecordingRenderer | null>(null);
  const [recording, setRecording] = useState<ParsedRecording | null>(null);
  const [state, setState] = useState<"idle" | "loading" | "ready" | "error">("idle");
  const [errorStatus, setErrorStatus] = useState<number>(0);
  const [playing, setPlaying] = useState(false);
  const [position, setPosition] = useState(0);
  const [speed, setSpeed] = useState<(typeof speeds)[number]>("1");
  const [renderFailed, setRenderFailed] = useState(false);
  const applied = useRef(-1);
  const busy = useRef<Promise<void>>(Promise.resolve());
  const clock = useRef<{ start: number; base: number } | null>(null);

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
    if (state === "ready" && canvas.current && !renderer.current) {
      renderer.current = new RecordingRenderer(canvas.current);
      void seek(0);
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
      setPosition(offset);
      if (clock.current) clock.current = { start: performance.now(), base: offset };
      await applyTo(frameAt(recording.frames, offset));
    },
    [recording, applyTo],
  );

  useEffect(() => {
    if (!playing || !recording) return;
    let raf = 0;
    clock.current = { start: performance.now(), base: position >= recording.duration ? 0 : position };
    if (position >= recording.duration) void seek(0);
    const tick = (now: number) => {
      const c = clock.current;
      if (!c) return;
      const pos = Math.min(recording.duration, c.base + (now - c.start) * Number(speed));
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
  }, [playing, speed, recording]);

  if (state === "idle") {
    return (
      <div className="player" data-testid="player">
        <p className="muted">{t("recording.replayAudited")}</p>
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
  const duration = recording?.duration ?? 0;
  return (
    <div className="player" data-testid="player">
      {renderFailed ? <Alert tone="warning" title={t("recording.renderFailed")} testId="replay-render-failed" /> : null}
      <canvas ref={canvas} className="player-canvas" role="img" aria-label={t("recording.canvas")} data-testid="player-canvas" />
      <div className="player-controls">
        <Button variant="primary" onClick={() => setPlaying((p) => !p)} data-testid="player-play">
          {playing ? t("recording.pause") : t("recording.play")}
        </Button>
        <label className="player-seek">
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
        <span className="player-time" data-testid="player-time">
          {formatDuration(position)} / {formatDuration(duration)}
        </span>
        <SelectField label={t("recording.speed")} value={speed} onChange={(v) => setSpeed((speeds as readonly string[]).includes(v) ? (v as (typeof speeds)[number]) : "1")} options={speeds.map((s) => ({ value: s, label: t("recording.speedValue", { speed: s }) }))} testId="player-speed" />
      </div>
      {recording?.end ? <p className="muted">{t("recording.endReason", { reason: recording.end.reason })}</p> : null}
    </div>
  );
}
