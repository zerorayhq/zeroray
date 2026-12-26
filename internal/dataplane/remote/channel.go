// Package remote is the data plane side of the WS6 remote access gateway:
// the IF-7 remote session channel (api/spec/remote-channel.md). It accepts
// the browser WebSocket, authorizes the session, shows the recording notice,
// opens the IF-3 `remote` stream with the control-plane-signed connection
// parameters, relays Guacamole instructions under the clipboard and
// file-transfer filter (FR-ACC-05), records the session (IF-10, FR-REC-01)
// and ends it on revocation, idle timeout or recording failure.
//
// The package depends only on contract types. WS4 (internal/dataplane/edge)
// mounts Handler on the portal host under /remote/v1/ and forwards
// revocations; cmd/dataplane wires the Edge API clients and the WS5 tunnel
// server into Deps.
package remote

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

// Subprotocol is the IF-7 WebSocket subprotocol.
const Subprotocol = "zeroray-remote.v1"

// IF-7 limits and timers.
const (
	maxBrowserInstruction = 8192
	maxBrowserMessage     = 65536
	maxServerMessage      = 1 << 20
	sizeTimeout           = 10 * time.Second
	noticeTimeout         = 120 * time.Second
	browserSilence        = 20 * time.Second
	firstAckTimeout       = 10 * time.Second
	revocationGrace       = 2 * time.Second
	defaultPendingWait    = 10 * time.Second
	defaultIdleTimeout    = 15 * time.Minute
	renewRetry            = 5 * time.Second
	// revocationRace bounds how long a stream that ended without a clean
	// end waits for a revocation the ray may have applied first.
	revocationRace = time.Second
)

// Close codes of IF-7 section 5.
const (
	CloseNormal         = websocket.StatusNormalClosure
	CloseGoingAway      = websocket.StatusGoingAway
	CloseProtocol       = websocket.StatusCode(4400)
	CloseUnauthorized   = websocket.StatusCode(4401)
	CloseForbidden      = websocket.StatusCode(4403)
	CloseIdle           = websocket.StatusCode(4408)
	ClosePending        = websocket.StatusCode(4409)
	CloseRecording      = websocket.StatusCode(4412)
	CloseRateLimited    = websocket.StatusCode(4429)
	CloseInternal       = websocket.StatusCode(4500)
	CloseTargetDown     = websocket.StatusCode(4502)
	CloseBrowserTimeout = websocket.StatusCode(4504)
)

// Deps are the collaborators of the channel. All fields except Logger, Now,
// Metrics, Audit and Allow are required.
type Deps struct {
	// PortalOrigin returns the exact portal origin, `https://portal.<base-domain>`.
	PortalOrigin func() string
	// SessionToken returns the portal session token from the request cookie,
	// or "" when there is none. The token is a secret and is never logged.
	SessionToken func(r *http.Request) string
	// RequestContext builds the IF-2 request context (client IP from PROXY
	// protocol, user agent, request ID).
	RequestContext func(r *http.Request) *edgev1.RequestContext
	// Application returns an application from the current configuration.
	Application func(id string) (*edgev1.Application, bool)
	// Auth, Access and Recording are the Edge API clients.
	Auth      edgev1.AuthServiceClient
	Access    edgev1.AccessServiceClient
	Recording edgev1.RecordingServiceClient
	// OpenStream is the WS5 tunnel server's OpenStream.
	OpenStream func(ctx context.Context, rayGroupID string, open *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error)
	// Allow applies the rate limit of section 8.3; nil allows everything.
	Allow func(r *http.Request) bool
	// Audit receives IF-8 events (access.session_start, access.session_end);
	// nil drops them.
	Audit func(*commonv1.AuditRecord)
	// PendingWait is the webhook timeout for pending decisions; 0 means 10 s.
	PendingWait time.Duration
	// IdleTimeout is the installation default remote idle timeout; 0 means
	// 15 minutes.
	IdleTimeout time.Duration
	Metrics     *Metrics
	Logger      *slog.Logger
	Now         func() time.Time
}

// Handler serves IF-7 channels and tracks them for revocation.
type Handler struct {
	d   Deps
	log *slog.Logger

	mu       sync.Mutex
	channels map[*channel]struct{}
	draining bool
	// beforeAdd runs between the draining check and the registration;
	// tests use it to start Shutdown in that window.
	beforeAdd func()
}

// NewHandler returns a handler.
func NewHandler(d Deps) *Handler {
	if d.Logger == nil {
		d.Logger = slog.New(slog.DiscardHandler)
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.PendingWait <= 0 {
		d.PendingWait = defaultPendingWait
	}
	if d.IdleTimeout <= 0 {
		d.IdleTimeout = defaultIdleTimeout
	}
	return &Handler{d: d, log: d.Logger, channels: map[*channel]struct{}{}}
}

// endState says how and why a channel ends.
type endState struct {
	code   websocket.StatusCode
	text   string
	reason edgev1.RecordingCloseReason
}

var (
	endUserDisconnect = endState{CloseNormal, "user disconnected", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_USER_DISCONNECT}
	endTargetClosed   = endState{CloseNormal, "target closed the session", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_TARGET_CLOSED}
	endShutdown       = endState{CloseGoingAway, "data plane shutting down", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_ERROR}
	endProtocol       = endState{CloseProtocol, "protocol violation", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_ERROR}
	endUnauth         = endState{CloseUnauthorized, "not authenticated", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_LOGOUT}
	endDenied         = endState{CloseForbidden, "access denied", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_POLICY_DENIED}
	endRevoked        = endState{CloseForbidden, "access revoked", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_REVOKED}
	endLogout         = endState{CloseForbidden, "logged out", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_LOGOUT}
	endIdle           = endState{CloseIdle, "idle timeout", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_IDLE_TIMEOUT}
	endPending        = endState{ClosePending, "decision pending", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_POLICY_DENIED}
	// endRateLimited: the per-user decision limit (section 8.3) refused
	// Authorize; no session started, so the recording reason is unused.
	endRateLimited = endState{CloseRateLimited, "too many requests", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_POLICY_DENIED}
	endRecording   = endState{CloseRecording, "recording required but failed", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_RECORDING_FAILED}
	endInternal    = endState{CloseInternal, "internal error", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_ERROR}
	endTargetDown  = endState{CloseTargetDown, "target unavailable", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_RAY_LOST}
	endCredentials = endState{CloseTargetDown, "stored credentials unavailable", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_ERROR}
	endBrowserGone = endState{CloseBrowserTimeout, "browser unresponsive", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_ERROR}
	// endTargetError: the target or guacd reported an error (for example an
	// RDP security negotiation the server refused) and the session ended.
	endTargetError = endState{CloseTargetDown, "target reported an error", edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_TARGET_CLOSED}
)

// channel is one IF-7 channel.
type channel struct {
	h        *Handler
	id       string
	ws       *websocket.Conn
	token    string
	tokenSum [32]byte
	rc       *edgev1.RequestContext
	app      *edgev1.Application

	ctx    context.Context
	cancel context.CancelFunc

	mu  sync.Mutex
	end *endState
	// targetErr is the first Guacamole `error` the ray relayed (its
	// status name and code; the ray already replaced guacd's text,
	// ADR-0029 decision 6). A session that then ends is a target failure.
	targetErr    string
	targetStatus int
	// targetDisconnected is set when the ray relayed guacd's `disconnect`:
	// a stream that closes after it ended normally.
	targetDisconnected bool
	// promptLogged is set once a dropped `required` was logged.
	promptLogged bool
	ended        chan struct{}
	grant        *edgev1.AccessGrant
	session      *edgev1.Session
	rayID        string
	filter       *Filter
	rec          *Recorder
	lastInput    time.Time
	lastBrowser  time.Time
	stream       net.Conn // set when the relay starts
	streamW      *guac.Writer
	wmu          sync.Mutex // serializes stream writes
	started      bool       // session_start was written
	ackCh        chan string
	sizeCh       chan guac.Instruction
	rctx         context.Context
}

// finish records the first end reason and cancels the channel.
func (c *channel) finish(e endState) {
	c.mu.Lock()
	if c.end == nil {
		// The browser disconnects after showing a target error, and guacd
		// closes the stream after sending one: both end the session because
		// of the target, not the user.
		if c.targetStatus != 0 && (e == endUserDisconnect || e == endTargetClosed) {
			e = endTargetError
		}
		c.end = &e
		close(c.ended)
	}
	c.mu.Unlock()
	c.cancel()
}

// streamEnded ends the channel because the ray stream closed or failed.
// The ray enforces grant revocation too (FR-CON-04) and may close the
// stream a moment before the data plane applies the same revocation; IF-3
// carries no reason for that close. So a stream that ends without guacd's
// `disconnect` or an `error` waits up to revocationRace for a revocation
// (or a grant expiry) to end the channel first, and the browser sees 4403
// instead of a target close (IF-7 section 5, FR-ACC-03, FR-POL-07). A
// revocation applied during the wait ends the channel at once, so the
// 2 seconds from its receipt still hold.
func (c *channel) streamEnded(e endState) {
	c.mu.Lock()
	clean := c.targetDisconnected || c.targetStatus != 0
	c.mu.Unlock()
	if !clean {
		t := time.NewTimer(revocationRace)
		defer t.Stop()
		select {
		case <-c.ended:
			return
		case <-t.C:
		}
	}
	c.finish(e)
}

func (c *channel) endState() endState {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.end == nil {
		return endInternal
	}
	return *c.end
}

// ServeHTTP implements the endpoint of IF-7 section 1.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/remote/v1/connect" {
		http.NotFound(w, r)
		return
	}
	origin := r.Header.Get("Origin")
	want := h.d.PortalOrigin()
	if origin == "" || subtle.ConstantTimeCompare([]byte(origin), []byte(want)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !offersSubprotocol(r) {
		http.Error(w, "subprotocol "+Subprotocol+" required", http.StatusBadRequest)
		return
	}
	if h.d.Allow != nil && !h.d.Allow(r) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	h.mu.Lock()
	draining := h.draining
	h.mu.Unlock()
	if draining {
		http.Error(w, "shutting down", http.StatusServiceUnavailable)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols: []string{Subprotocol},
		// The Origin header was checked above against the exact portal
		// origin, which is stricter than the library's host comparison.
		InsecureSkipVerify: true,
		CompressionMode:    websocket.CompressionDisabled,
	})
	if err != nil {
		return // Accept has written a 400.
	}
	ws.SetReadLimit(maxBrowserMessage + 1)
	token := h.d.SessionToken(r)
	c := &channel{
		h:      h,
		id:     uuid.Must(uuid.NewV7()).String(),
		ws:     ws,
		token:  token,
		rc:     h.d.RequestContext(r),
		ended:  make(chan struct{}),
		ackCh:  make(chan string, 1),
		sizeCh: make(chan guac.Instruction, 1),
	}
	c.tokenSum = sha256.Sum256([]byte(token))
	c.ctx, c.cancel = context.WithCancel(context.WithoutCancel(r.Context()))
	defer c.cancel()
	// Reads use their own context: cancelling a read context closes the
	// WebSocket without a close frame, so the reader stays alive until the
	// close handshake is done.
	var rcancel context.CancelFunc
	c.rctx, rcancel = context.WithCancel(context.WithoutCancel(r.Context()))
	defer rcancel()
	if h.beforeAdd != nil {
		h.beforeAdd()
	}
	if !h.add(c) {
		// Shutdown began after the draining check above; the channel never
		// started a session, so it only needs its close frame.
		_ = ws.Close(endShutdown.code, endShutdown.text)
		return
	}
	defer h.remove(c)
	c.run(r.URL.Query().Get("application"))
}

func offersSubprotocol(r *http.Request) bool {
	for _, v := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			if strings.TrimSpace(p) == Subprotocol {
				return true
			}
		}
	}
	return false
}

// add registers a channel unless Shutdown has begun; the draining check
// and the registration share one critical section, so Shutdown either
// sees the channel or add refuses it (FR-AUD-01: no session escapes the
// drain without its end).
func (h *Handler) add(c *channel) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.draining {
		return false
	}
	h.channels[c] = struct{}{}
	return true
}

func (h *Handler) remove(c *channel) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.channels, c)
}

// Shutdown stops accepting channels and ends the open ones with 1001.
func (h *Handler) Shutdown() {
	h.mu.Lock()
	h.draining = true
	cs := make([]*channel, 0, len(h.channels))
	for c := range h.channels {
		cs = append(cs, c)
	}
	h.mu.Unlock()
	for _, c := range cs {
		c.finish(endShutdown)
	}
}

// ApplyRevocations ends every channel a revocation covers, within the 2
// seconds IF-7 section 5 allows: the channel is cancelled at once and its
// close completes asynchronously.
func (h *Handler) ApplyRevocations(revs []*edgev1.Revocation) {
	h.mu.Lock()
	cs := make([]*channel, 0, len(h.channels))
	for c := range h.channels {
		cs = append(cs, c)
	}
	h.mu.Unlock()
	for _, c := range cs {
		for _, rv := range revs {
			if c.coveredBy(rv) {
				e := endRevoked
				if rv.GetReason() == edgev1.RevocationReason_REVOCATION_REASON_LOGOUT {
					e = endLogout
				}
				c.finish(e)
				break
			}
		}
	}
}

func (c *channel) coveredBy(rv *edgev1.Revocation) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch t := rv.GetTarget().(type) {
	case *edgev1.Revocation_SessionTokenSha256:
		return subtle.ConstantTimeCompare(t.SessionTokenSha256, c.tokenSum[:]) == 1
	case *edgev1.Revocation_UserId:
		return c.session != nil && c.session.GetUser().GetUserId() == t.UserId
	case *edgev1.Revocation_ApplicationId:
		return c.app != nil && c.app.GetApplicationId() == t.ApplicationId
	case *edgev1.Revocation_GrantJti:
		return c.grant != nil && c.grant.GetJti() == t.GrantJti
	case *edgev1.Revocation_RayId:
		return c.rayID != "" && c.rayID == t.RayId
	}
	return rv.GetSessionId() != "" && c.session != nil && c.session.GetSessionId() == rv.GetSessionId()
}

func (c *channel) send(ins ...guac.Instruction) error {
	var b []byte
	for _, in := range ins {
		b = append(b, in.Raw...)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), 10*time.Second)
	defer cancel()
	return c.ws.Write(ctx, websocket.MessageText, b)
}

func (c *channel) status(state string) { _ = c.send(guac.New("zeroray-status", state)) }

// readMessage reads one browser message and parses it (section 2).
func (c *channel) readMessage(ctx context.Context) ([]guac.Instruction, error) {
	typ, msg, err := c.ws.Read(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageText || len(msg) > maxBrowserMessage {
		return nil, errProtocol
	}
	ins, err := guac.ParseMessage(msg, maxBrowserInstruction)
	if err != nil {
		return nil, errProtocol
	}
	c.mu.Lock()
	c.lastBrowser = c.h.d.Now()
	c.mu.Unlock()
	return ins, nil
}

var errProtocol = errors.New("remote: protocol violation")

// isKeepalive answers a channel ping (section 2.1) and reports whether the
// instruction was channel-internal.
func (c *channel) channelInternal(in guac.Instruction) bool {
	if in.Opcode != "" {
		return false
	}
	if in.Arg(0) == "ping" && len(in.Args) == 2 {
		_ = c.send(in)
	}
	return true
}

// run is the channel lifecycle of IF-7 section 3.
func (c *channel) run(appID string) {
	d := c.h.d
	start := d.Now()
	defer func() { c.close(start) }()
	if err := c.send(guac.New("", c.id)); err != nil {
		c.finish(endBrowserGone)
		return
	}

	// Step 2: initial size within 10 seconds.
	go c.browserLoop()
	var size guac.Instruction
	st := time.NewTimer(sizeTimeout)
	select {
	case size = <-c.sizeCh:
		st.Stop()
	case <-st.C:
		c.finish(endProtocol)
		return
	case <-c.ended:
		st.Stop()
		return
	}

	// Step 3: authorization.
	if c.token == "" {
		c.finish(endUnauth)
		return
	}
	sess, err := d.Auth.GetSession(c.ctx, &edgev1.GetSessionRequest{SessionToken: c.token, Context: c.rc})
	if err != nil {
		if status.Code(err) == codes.Unauthenticated || status.Code(err) == codes.NotFound {
			c.finish(endUnauth)
		} else {
			c.finish(endInternal)
		}
		return
	}
	c.mu.Lock()
	c.session = sess.GetSession()
	c.mu.Unlock()
	app, ok := d.Application(appID)
	if !ok || !isRemote(app.GetProtocol()) {
		c.finish(endDenied)
		return
	}
	c.mu.Lock()
	c.app = app
	c.mu.Unlock()
	if d.Metrics != nil {
		g := d.Metrics.Sessions.WithLabelValues(protocolName(app.GetProtocol()))
		g.Inc()
		defer g.Dec()
	}

	c.status("authorizing")
	grant, params, ok := c.authorize()
	if !ok {
		return
	}

	// Step 4: recording notice (FR-REC-02).
	mode := modeName(app.GetRecordingMode())
	if mode != "" {
		_ = c.send(guac.New("zeroray-recording", mode, "notice"))
		t := time.NewTimer(noticeTimeout)
		select {
		case got := <-c.ackCh:
			t.Stop()
			if got != mode {
				c.finish(endProtocol)
				return
			}
		case <-t.C:
			c.finish(endIdle)
			return
		case <-c.ended:
			t.Stop()
			return
		}
	}

	// Step 5: recording start (FR-REC-01).
	if mode != "" {
		rec, err := OpenRecorder(c.ctx, d.Recording, RecordingStart{
			SessionToken: c.token, SessionID: c.session.GetSessionId(), UserID: c.session.GetUser().GetUserId(),
			ApplicationID: app.GetApplicationId(), GrantJTI: grant.GetJti(), Protocol: app.GetProtocol(),
			Mode: app.GetRecordingMode(), RequestID: c.rc.GetRequestId(), Metrics: d.Metrics,
		}, d.Now)
		if err == nil && mode == "required" {
			if err = rec.WaitFirstAck(c.ctx, firstAckTimeout); err != nil {
				_ = rec.Close(context.WithoutCancel(c.ctx), edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_RECORDING_FAILED, "first chunk not acknowledged")
			}
		}
		switch {
		case err != nil && mode == "required":
			c.h.log.Warn("remote: recording could not start", "channel_id", c.id, "application_id", app.GetApplicationId(), "error", err)
			c.finish(endRecording)
			return
		case err != nil:
			c.h.log.Warn("remote: recording could not start, session continues", "channel_id", c.id, "application_id", app.GetApplicationId(), "error", err)
			_ = c.send(guac.New("zeroray-recording", mode, "interrupted"))
		default:
			c.mu.Lock()
			c.rec = rec
			c.mu.Unlock()
		}
	}

	// Steps 6 and 7: stream and handshake.
	c.status("connecting")
	stream, ok := c.openStream(grant, params, size)
	if !ok {
		return
	}
	defer func() { _ = stream.Close() }()
	if c.rec != nil {
		_ = c.send(guac.New("zeroray-recording", mode, "active"))
	}
	c.status("connected")
	c.auditSessionStart()

	// Step 8: relay.
	go c.serverLoop(stream)
	go c.watch(mode)
	go c.renewLoop()
	<-c.ended
}

func isRemote(p commonv1.ApplicationProtocol) bool {
	switch p {
	case commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP, commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_VNC,
		commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_TELNET:
		return true
	}
	return false
}

func modeName(m edgev1.RecordingMode) string {
	switch m {
	case edgev1.RecordingMode_RECORDING_MODE_ON:
		return "on"
	case edgev1.RecordingMode_RECORDING_MODE_REQUIRED:
		return "required"
	}
	return ""
}
