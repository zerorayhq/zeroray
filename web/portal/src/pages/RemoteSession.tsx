import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import "@zeroray/remote-client/osk.css";
import { RemoteClient, type ConnectionStatus, type Credentials, type EndReason, type RecordingMode, type RecordingState } from "@zeroray/remote-client";
import type { Me } from "../api.ts";
import { setLive } from "../activity.ts";
import { Card, Layout } from "../components/Layout.tsx";
import { SessionPanel } from "../components/SessionPanel.tsx";
import { Spinner } from "../components/Spinner.tsx";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { navigate } from "../router.ts";
import { forgetRemote, remoteSession, type RemoteSession as Session } from "../remoteSessions.ts";

type CredentialName = "username" | "password" | "domain";

/** How long a transient transfer message stays visible. */
const messageMs = 8000;

interface Prompt<T, A> {
  args: A;
  resolve: (value: T) => void;
}

interface Download {
  url: string;
  name: string;
}

/**
 * Remote session shell (section 5.7, FR-ACC-03). It hosts the WS6 remote
 * client (@zeroray/remote-client, IF-7) and owns everything the user
 * sees around it: connection progress, the recording indicator for the
 * whole session including an interruption (FR-REC-02), the credential
 * prompt (FR-ACC-06), clipboard and file transfer when the grant allows
 * them (FR-ACC-05), and a localized message for every way a session ends.
 */
export function RemoteSession({ me, id }: { me: Me; id: string }) {
  const { t } = useI18n();
  const session = remoteSession(id);

  if (!session) {
    return (
      <Layout me={me} narrow>
        <Card testId="remote-expired">
          <p>{t("remote.expired")}</p>
          <div className="actions">
            <a className="button button-primary" href="/">
              {t("common.backToLauncher")}
            </a>
          </div>
        </Card>
      </Layout>
    );
  }
  return <RemoteShell me={me} session={session} />;
}

function RemoteShell({ me, session }: { me: Me; session: Session }) {
  const { t, language } = useI18n();
  const { remote, applicationId } = session;
  const keyboardHost = useRef<HTMLDivElement>(null);
  const [keyboardOpen, setKeyboardOpen] = useState(false);
  // The time stamp makes a repeated refusal of the same file name restart
  // the timer.
  const [tooLarge, setTooLarge] = useState<{ name: string; at: number } | null>(null);
  const downloadTooLarge = tooLarge?.name ?? null;

  // The too-large download message clears itself after a while.
  useEffect(() => {
    if (!tooLarge) return;
    const timer = window.setTimeout(() => setTooLarge(null), messageMs);
    return () => window.clearTimeout(timer);
  }, [tooLarge]);
  const stage = useRef<HTMLDivElement>(null);
  const client = useRef<RemoteClient | null>(null);
  const alive = useRef(true);
  const downloadsRef = useRef<Download[]>([]);

  const [status, setStatus] = useState<ConnectionStatus | "opening">("opening");
  const [recording, setRecording] = useState<{ mode: RecordingMode; state: RecordingState } | null>(null);
  const [ended, setEnded] = useState<{ reason: EndReason; canReconnect: boolean } | null>(null);
  const [notice, setNotice] = useState<Prompt<boolean, RecordingMode> | null>(null);
  const [credentials, setCredentials] = useState<Prompt<Credentials | null, CredentialName[]> | null>(null);
  const [clipboardOpen, setClipboardOpen] = useState(false);
  const [clipboardText, setClipboardText] = useState("");
  const [downloads, setDownloads] = useState<Download[]>([]);
  const [uploadFailed, setUploadFailed] = useState<string | null>(null);

  const accepted: RecordingMode | null = remote.recording && remote.recording_mode !== "off" ? remote.recording_mode : null;
  const graphical = remote.protocol === "rdp" || remote.protocol === "vnc";

  useEffect(() => {
    const container = stage.current;
    if (!container) return;
    alive.current = true;
    const guard =
      <A extends unknown[]>(fn: (...args: A) => void) =>
      (...args: A) => {
        if (alive.current) fn(...args);
      };
    const c = new RemoteClient({
      container,
      url: remote.websocket_url,
      acceptedRecordingMode: accepted,
      onRecordingNotice: (mode) =>
        new Promise<boolean>((resolve) => {
          if (!alive.current) return resolve(false);
          setNotice({ args: mode, resolve });
        }),
      onRecordingState: guard((mode: RecordingMode, state: RecordingState) => setRecording({ mode, state })),
      onStatus: guard((s: ConnectionStatus) => {
        setStatus(s);
        if (s === "connected") container.focus();
      }),
      onEnd: guard((reason: EndReason, canReconnect: boolean) => {
        setNotice(null);
        setCredentials(null);
        setEnded({ reason, canReconnect });
      }),
      onCredentialsRequired: (names) =>
        new Promise<Credentials | null>((resolve) => {
          if (!alive.current) return resolve(null);
          setCredentials({ args: names, resolve });
        }),
      // Clipboard text and files arrive only when the grant allows them (the
      // data plane filters them, section 8.4); the shell drops them again
      // when the launch result says no. Received text goes to the clipboard
      // panel, not to the system clipboard, which needs a user gesture.
      onClipboard: guard((text: string) => {
        if (remote.clipboard) setClipboardText(text);
      }),
      onFile: guard((blob: Blob, name: string) => {
        if (!remote.file_transfer) return;
        // Re-wrapped as an opaque download: a blob: URL is same-origin with
        // the portal, so a target-supplied text/html must never render.
        const item = { url: URL.createObjectURL(new Blob([blob], { type: "application/octet-stream" })), name };
        downloadsRef.current = [...downloadsRef.current, item];
        setDownloads(downloadsRef.current);
      }),
      onUploadRejected: guard((name: string) => setUploadFailed(name)),
      onDownloadRejected: guard((name: string) => {
        if (remote.file_transfer) setTooLarge({ name, at: Date.now() });
      }),
    });
    client.current = c;
    // React StrictMode (development builds only) mounts, cleans up and
    // mounts again, so a development launch opens and closes one extra
    // channel; production builds open exactly one.
    setLive(applicationId, true);
    c.connect();
    return () => {
      alive.current = false;
      // Leaving the view ends the session (IF-7 section 5: close 1000).
      c.disconnect();
      client.current = null;
      setLive(applicationId, false);
      forgetRemote(applicationId);
      for (const d of downloadsRef.current) URL.revokeObjectURL(d.url);
      downloadsRef.current = [];
    };
    // The shell is keyed by application; the launch result does not change.
  }, []);

  // On-screen keyboard of the remote client for touch devices, in the
  // portal language; it follows the width of its host.
  useEffect(() => {
    const host = keyboardHost.current;
    const c = client.current;
    if (!keyboardOpen || ended || !host || !c) return;
    const el = c.showKeyboard(language === "de" ? "de-de" : "en-us", host.clientWidth);
    host.appendChild(el);
    const observer = typeof ResizeObserver !== "undefined" ? new ResizeObserver(() => c.resizeKeyboard(host.clientWidth)) : null;
    observer?.observe(host);
    return () => {
      observer?.disconnect();
      c.hideKeyboard();
    };
  }, [keyboardOpen, ended, language]);

  const close = () => {
    client.current?.disconnect();
    navigate("/");
  };

  const answerNotice = (ok: boolean) => {
    notice?.resolve(ok);
    setNotice(null);
  };

  // From the first moment of a recorded launch until the channel closes (IF-7 section 4).
  const showIndicator = !ended && (remote.recording || recording !== null);
  const interrupted = recording?.state === "interrupted";
  const live = !ended && status === "connected";

  return (
    <div className="remote-shell" data-testid="remote-shell" data-status={ended ? "ended" : status}>
      <div className="remote-bar">
        <span className="remote-name">{session.name}</span>
        {showIndicator && (
          <span
            className={interrupted ? "recording-indicator recording-interrupted" : "recording-indicator"}
            role="status"
            title={interrupted ? t("remote.recordingInterruptedLabel") : t("remote.recordingLabel")}
            data-testid="recording-indicator"
            data-state={recording?.state ?? "notice"}
          >
            <span className={interrupted ? "rec-dot" : "rec-dot rec-dot-live"} aria-hidden="true" />
            <span>{interrupted ? t("remote.recordingInterrupted") : t("remote.recording")}</span>
            <span className="visually-hidden">{interrupted ? t("remote.recordingInterruptedLabel") : t("remote.recordingLabel")}</span>
          </span>
        )}
        <div className="remote-tools">
          <button
            type="button"
            className="button button-small button-on-dark"
            aria-pressed={keyboardOpen}
            aria-controls="remote-keyboard"
            disabled={!live}
            onClick={() => setKeyboardOpen((v) => !v)}
            data-testid="remote-keyboard-toggle"
          >
            {t("remote.keyboard")}
          </button>
          {graphical && (
            <button
              type="button"
              className="button button-small button-on-dark"
              disabled={!live}
              onClick={() => client.current?.sendCtrlAltDelete()}
              data-testid="remote-cad"
            >
              {t("remote.ctrlAltDel")}
            </button>
          )}
          {remote.clipboard && (
            <button
              type="button"
              className="button button-small button-on-dark"
              aria-expanded={clipboardOpen}
              onClick={() => setClipboardOpen((v) => !v)}
              data-testid="remote-clipboard-toggle"
            >
              {t("remote.clipboard")}
            </button>
          )}
          {remote.file_transfer && (
            <label className={live ? "button button-small button-on-dark" : "button button-small button-on-dark is-disabled"}>
              {t("remote.upload")}
              <input
                type="file"
                className="visually-hidden"
                disabled={!live}
                onChange={(event) => {
                  const file = event.target.files?.[0];
                  if (file) {
                    setUploadFailed(null);
                    client.current?.upload(file);
                  }
                  event.target.value = "";
                }}
                data-testid="remote-upload"
              />
            </label>
          )}
          <SessionPanel me={me} />
          <button type="button" className="button button-small button-on-dark" onClick={close} data-testid="remote-close">
            {t("remote.close")}
          </button>
        </div>
      </div>

      {(clipboardOpen || downloads.length > 0 || uploadFailed || downloadTooLarge) && (
        <div className="remote-drawer">
          {clipboardOpen && <ClipboardPanel text={clipboardText} onChange={setClipboardText} onSend={(text) => client.current?.sendClipboard(text)} disabled={!live} />}
          {downloadTooLarge && (
            <p className="inline-error" role="alert" data-testid="remote-download-too-large">
              {t("remote.downloadTooLarge", { name: downloadTooLarge })}
            </p>
          )}
          {uploadFailed && (
            <p className="inline-error" role="alert" data-testid="remote-upload-failed">
              {t("remote.uploadFailed", { name: uploadFailed })}
            </p>
          )}
          {downloads.length > 0 && (
            <div className="remote-downloads" data-testid="remote-downloads">
              <span>{t("remote.downloads")}</span>
              {downloads.map((d) => (
                <a key={d.url} className="button button-small button-secondary" href={d.url} download={d.name} data-testid="remote-download">
                  {d.name}
                </a>
              ))}
            </div>
          )}
        </div>
      )}

      <div className="remote-stage" data-protocol={remote.protocol}>
        <div className="remote-display" id="remote-client" ref={stage} tabIndex={0} aria-label={t("remote.displayLabel", { name: session.name })} data-testid="remote-display" />
        {!ended && status !== "connected" && !notice && !credentials && (
          <div className="remote-overlay" data-testid="remote-status">
            <Spinner label={t(`remote.status.${status}`)} />
          </div>
        )}
        {notice && (
          <div className="remote-overlay">
            <div className="card remote-dialog" role="dialog" aria-modal="true" aria-labelledby="remote-notice-title" data-testid="remote-notice">
              <h2 id="remote-notice-title">
                <span className="rec-dot rec-dot-large" aria-hidden="true" />
                {t("launch.notice.title")}
              </h2>
              <p data-testid="remote-notice-mode">{t(`remote.notice.${notice.args}`)}</p>
              {remote.recording_notice && <blockquote className="notice-text">{remote.recording_notice}</blockquote>}
              <div className="actions">
                <button type="button" className="button button-secondary" onClick={() => answerNotice(false)}>
                  {t("common.cancel")}
                </button>
                <button type="button" className="button button-primary" autoFocus onClick={() => answerNotice(true)} data-testid="remote-notice-accept">
                  {t("launch.notice.accept")}
                </button>
              </div>
            </div>
          </div>
        )}
        {credentials && (
          <div className="remote-overlay">
            <CredentialDialog
              names={credentials.args}
              onDone={(values) => {
                credentials.resolve(values);
                setCredentials(null);
                if (values) stage.current?.focus();
              }}
            />
          </div>
        )}
        {ended && (
          <div className="remote-overlay">
            <div className="card remote-dialog" role="alertdialog" aria-modal="true" aria-labelledby="remote-ended-title" aria-describedby="remote-ended-reason" data-testid="remote-ended" data-reason={ended.reason}>
              <h2 id="remote-ended-title">{t("remote.ended.title")}</h2>
              <p id="remote-ended-reason" data-testid="remote-ended-reason">{t(`remote.end.${ended.reason}`)}</p>
              <div className="actions">
                <button type="button" className="button button-secondary" autoFocus={!ended.canReconnect} onClick={() => navigate("/")}>
                  {t("common.backToLauncher")}
                </button>
                {ended.canReconnect && (
                  <button
                    type="button"
                    className="button button-primary"
                    autoFocus
                    onClick={() => navigate(`/launch/${encodeURIComponent(applicationId)}`, { replace: true })}
                    data-testid="remote-reconnect"
                  >
                    {t("remote.reconnect")}
                  </button>
                )}
              </div>
            </div>
          </div>
        )}
      </div>
      <div className="remote-keyboard" id="remote-keyboard" role="group" aria-label={t("remote.keyboardLabel")} ref={keyboardHost} hidden={!keyboardOpen || !!ended} data-testid="remote-keyboard" />
    </div>
  );
}

function ClipboardPanel({ text, onChange, onSend, disabled }: { text: string; onChange: (text: string) => void; onSend: (text: string) => void; disabled: boolean }) {
  const { t } = useI18n();
  const fieldId = useId();
  const hintId = useId();
  return (
    <div className="remote-clipboard stack" data-testid="remote-clipboard">
      <label htmlFor={fieldId} className="field-label">
        {t("remote.clipboardLabel")}
      </label>
      <textarea
        id={fieldId}
        className="input"
        rows={3}
        value={text}
        aria-describedby={hintId}
        onChange={(event) => onChange(event.target.value)}
        data-testid="remote-clipboard-text"
      />
      <p id={hintId} className="field-hint">
        {t("remote.clipboardHint")}
      </p>
      <div className="actions">
        <button type="button" className="button button-small button-primary" disabled={disabled} onClick={() => onSend(text)} data-testid="remote-clipboard-send">
          {t("remote.clipboardSend")}
        </button>
      </div>
    </div>
  );
}

function CredentialDialog({ names, onDone }: { names: CredentialName[]; onDone: (values: Credentials | null) => void }) {
  const { t } = useI18n();
  const base = useId();
  const [values, setValues] = useState<Credentials>({});
  const submit = (event: FormEvent) => {
    event.preventDefault();
    onDone(values);
  };
  return (
    <form className="card remote-dialog stack" role="dialog" aria-modal="true" aria-labelledby={`${base}-title`} onSubmit={submit} data-testid="remote-credentials">
      <h2 id={`${base}-title`}>{t("remote.credentials.title")}</h2>
      <p className="muted">{t("remote.credentials.intro")}</p>
      {names.map((name, i) => (
        <div key={name} className="stack">
          <label htmlFor={`${base}-${name}`} className="field-label">
            {t(`remote.credentials.${name}`)}
          </label>
          <input
            id={`${base}-${name}`}
            className="input"
            type={name === "password" ? "password" : "text"}
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            autoFocus={i === 0}
            value={values[name] ?? ""}
            onChange={(event) => setValues((v) => ({ ...v, [name]: event.target.value }))}
            data-testid={`remote-credential-${name}`}
          />
        </div>
      ))}
      <div className="actions">
        <button type="button" className="button button-secondary" onClick={() => onDone(null)}>
          {t("common.cancel")}
        </button>
        <button type="submit" className="button button-primary" data-testid="remote-credentials-submit">
          {t("remote.credentials.submit")}
        </button>
      </div>
    </form>
  );
}
