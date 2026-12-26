package remote

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

// authorize runs step 3 of IF-7 section 3: Authorize, waiting on a pending
// decision up to the webhook timeout.
func (c *channel) authorize() (*edgev1.AccessGrant, *commonv1.SignedMessage, bool) {
	d := c.h.d
	deadline := d.Now().Add(d.PendingWait)
	waiting := false
	for {
		res, err := d.Access.Authorize(c.ctx, &edgev1.AuthorizeRequest{
			SessionToken: c.token, ApplicationId: c.app.GetApplicationId(), Context: c.rc,
		})
		if err != nil {
			if c.ctx.Err() != nil {
				return nil, nil, false
			}
			switch status.Code(err) {
			case codes.Unauthenticated:
				c.finish(endUnauth)
			case codes.ResourceExhausted:
				// The PEP's per-user decision limiter (section 8.3) is
				// the only source of ResourceExhausted on Authorize.
				c.finish(endRateLimited)
			default:
				c.h.log.Warn("remote: authorize failed", "channel_id", c.id, "error", err)
				c.finish(endInternal)
			}
			return nil, nil, false
		}
		if g := res.GetDecision().GetGrant(); g != nil {
			if g.GetApplicationId() != c.app.GetApplicationId() || res.GetRemoteParameters() == nil {
				c.h.log.Warn("remote: allow without remote parameters", "channel_id", c.id, "application_id", c.app.GetApplicationId())
				c.finish(endInternal)
				return nil, nil, false
			}
			c.mu.Lock()
			c.grant = g
			c.mu.Unlock()
			return g, res.GetRemoteParameters(), true
		}
		den := res.GetDecision().GetDenial()
		if den.GetReason() != edgev1.DenyReason_DENY_REASON_PENDING {
			c.finish(endDenied)
			return nil, nil, false
		}
		left := deadline.Sub(d.Now())
		if left <= 0 {
			c.finish(endPending)
			return nil, nil, false
		}
		if !waiting {
			waiting = true
			c.status("waiting")
		}
		wait := den.GetRetryAfter().AsDuration()
		if wait <= 0 || wait > time.Second {
			wait = time.Second
		}
		if wait > left {
			wait = left
		}
		select {
		case <-time.After(wait):
		case <-c.ctx.Done():
			return nil, nil, false
		}
	}
}

// openStream runs steps 6 and 7: StreamOpen with the signed parameters, one
// re-authorization on CREDENTIALS_UNAVAILABLE (section 6.1), then the
// initial size as the first instruction on the accepted stream (ADR-0029
// decision 1).
func (c *channel) openStream(grant *edgev1.AccessGrant, params *commonv1.SignedMessage, size guac.Instruction) (net.Conn, bool) {
	d := c.h.d
	retried := false
	for {
		open := &tunnelv1.StreamOpen{
			StreamType:       tunnelv1.StreamType_STREAM_TYPE_REMOTE,
			ApplicationId:    c.app.GetApplicationId(),
			AccessGrant:      grant.GetToken(),
			RequestId:        requestID(c.rc),
			RemoteParameters: params,
		}
		conn, res, err := d.OpenStream(c.ctx, grant.GetRayGroupId(), open)
		if err != nil {
			if c.ctx.Err() == nil {
				c.h.log.Info("remote: no ray reachable", "channel_id", c.id, "application_id", c.app.GetApplicationId(), "error", err)
				c.finish(endTargetDown)
			}
			return nil, false
		}
		if rej := res.GetReject(); rej != nil || conn == nil {
			code := rej.GetCode()
			c.h.log.Info("remote: stream rejected", "channel_id", c.id, "application_id", c.app.GetApplicationId(), "code", code.String())
			if code == tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_CREDENTIALS_UNAVAILABLE {
				if !retried {
					retried = true
					g, p, ok := c.authorize()
					if !ok {
						return nil, false
					}
					grant, params = g, p
					continue
				}
				c.finish(endCredentials)
				return nil, false
			}
			c.finish(endTargetDown)
			return nil, false
		}
		_ = conn.SetWriteDeadline(d.Now().Add(10 * time.Second))
		if _, err := conn.Write(guac.New("size", size.Args...).Raw); err != nil {
			_ = conn.Close()
			c.finish(endTargetDown)
			return nil, false
		}
		_ = conn.SetWriteDeadline(time.Time{})
		var rp tunnelv1.RemoteConnectionParameters
		// The data plane reads, but does not verify, the parameters: it only
		// needs the credential mode for the argv filter. The ray
		// verifies the signature.
		_ = proto.Unmarshal(params.GetPayload(), &rp)
		prompt := rp.GetCredentialsMode() != tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_STORED
		now := d.Now()
		c.mu.Lock()
		c.rayID = res.GetAccept().GetRayId()
		c.stream = conn
		c.streamW = guac.NewWriter(conn)
		c.filter = NewFilter(Flags{Clipboard: grant.GetFlags().GetClipboard(), FileTransfer: grant.GetFlags().GetFileTransfer()}, prompt)
		c.lastInput, c.lastBrowser = now, now
		c.mu.Unlock()
		return conn, true
	}
}

func requestID(rc *edgev1.RequestContext) string {
	if id := rc.GetRequestId(); id != "" {
		return id
	}
	return uuid.Must(uuid.NewV7()).String()
}

// writeStream writes instructions to the ray; both relay directions
// use it (refusal acks come from the server loop).
func (c *channel) writeStream(ins ...guac.Instruction) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	w := c.streamW
	c.mu.Unlock()
	if w == nil || len(ins) == 0 {
		return nil
	}
	return w.Write(ins...)
}

// browserLoop is the only WebSocket reader. Before the relay starts it
// answers keepalives and takes the notice acknowledgement; afterwards it
// applies the filter of section 3.1.
func (c *channel) browserLoop() {
	m := c.h.d.Metrics
	gotSize := false
	for {
		ins, err := c.readMessage(c.rctx)
		if err != nil {
			if c.ctx.Err() == nil {
				switch {
				case errors.Is(err, errProtocol):
					c.finish(endProtocol)
				case websocket.CloseStatus(err) != -1:
					c.finish(endUserDisconnect)
				default:
					c.finish(endBrowserGone)
				}
			}
			return
		}
		var out []guac.Instruction
		for _, in := range ins {
			if !gotSize {
				// IF-7 section 3 step 2: the first instruction is the
				// handshake size.
				if !ValidHandshakeSize(in) {
					c.finish(endProtocol)
					return
				}
				gotSize = true
				c.sizeCh <- in
				continue
			}
			if c.channelInternal(in) {
				continue
			}
			if in.Opcode == "zeroray-recording-ack" && len(in.Args) == 1 {
				select {
				case c.ackCh <- in.Args[0]:
				default:
				}
				continue
			}
			if strings.HasPrefix(in.Opcode, "zeroray-") {
				m.dropped(in.Opcode)
				continue
			}
			c.mu.Lock()
			f, rec := c.filter, c.rec
			c.mu.Unlock()
			if f == nil {
				if in.Opcode == "disconnect" {
					c.finish(endUserDisconnect)
					return
				}
				m.dropped(in.Opcode)
				continue
			}
			v := f.Browser(in)
			if v.Disconnect {
				c.finish(endUserDisconnect)
				return
			}
			if len(v.Reply) > 0 {
				_ = c.send(v.Reply...)
			}
			if v.Dropped {
				m.dropped(in.Opcode)
			}
			if !v.Forward {
				continue
			}
			if v.UserInput {
				c.mu.Lock()
				c.lastInput = c.h.d.Now()
				c.mu.Unlock()
			}
			if v.Record && rec != nil {
				rec.Browser(in)
			}
			out = append(out, in)
		}
		if err := c.writeStream(out...); err != nil {
			if c.ctx.Err() == nil {
				c.streamEnded(endTargetDown)
			}
			return
		}
	}
}

// serverLoop relays ray instructions to the browser under the filter
// of section 3.2, records them and re-packs them into messages of at most
// 1 MiB.
func (c *channel) serverLoop(stream net.Conn) {
	m := c.h.d.Metrics
	r := guac.NewReader(stream, maxServerMessage)
	var batch []byte
	flush := func() bool {
		if len(batch) == 0 {
			return true
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), 30*time.Second)
		err := c.ws.Write(ctx, websocket.MessageText, batch)
		cancel()
		batch = batch[:0]
		if err != nil && c.ctx.Err() == nil {
			c.finish(endBrowserGone)
		}
		return err == nil
	}
	for {
		in, err := r.Read()
		if err != nil {
			flush()
			if c.ctx.Err() == nil {
				if errors.Is(err, io.EOF) {
					c.streamEnded(endTargetClosed)
				} else {
					c.streamEnded(endTargetDown)
				}
			}
			return
		}
		// The ray never sends channel-internal or ZeroRay control
		// instructions; drop them so a ray cannot spoof the UI state.
		if in.Opcode == "" || strings.HasPrefix(in.Opcode, "zeroray-") {
			m.dropped("other")
			continue
		}
		c.mu.Lock()
		f, rec := c.filter, c.rec
		c.mu.Unlock()
		v := f.Server(in)
		if len(v.Reply) > 0 {
			_ = c.writeStream(v.Reply...)
		}
		if !v.Forward {
			m.dropped(in.Opcode)
			if in.Opcode == "required" {
				c.noteDroppedPrompt(in)
			}
			continue
		}
		switch in.Opcode {
		case "error":
			c.noteTargetError(in)
		case "disconnect":
			c.mu.Lock()
			c.targetDisconnected = true
			c.mu.Unlock()
		}
		if rec != nil {
			rec.Server(in)
		}
		if len(batch)+len(in.Raw) > maxServerMessage && !flush() {
			return
		}
		batch = append(batch, in.Raw...)
		if r.Buffered() == 0 && !flush() {
			return
		}
	}
}

// watch enforces the idle timeout, the browser keepalive and recording
// health (sections 2.1, 4 and 5).
func (c *channel) watch(mode string) {
	d := c.h.d
	idle := c.app.GetRemoteIdleTimeout().AsDuration()
	if idle <= 0 {
		idle = d.IdleTimeout
	}
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		c.mu.Lock()
		rec := c.rec
		c.mu.Unlock()
		var failed <-chan struct{}
		if rec != nil {
			failed = rec.Failed()
		}
		select {
		case <-c.ended:
			return
		case <-failed:
			if mode == "required" {
				c.h.log.Warn("remote: recording failed, ending session", "channel_id", c.id)
				c.finish(endRecording)
				return
			}
			c.h.log.Warn("remote: recording interrupted", "channel_id", c.id)
			c.mu.Lock()
			c.rec = nil
			c.mu.Unlock()
			_ = c.send(guac.New("zeroray-recording", mode, "interrupted"))
			go func() {
				_ = rec.Close(context.WithoutCancel(c.ctx), edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_RECORDING_FAILED, "acknowledgements stopped")
			}()
			continue
		case <-t.C:
		}
		now := d.Now()
		c.mu.Lock()
		lastInput, lastBrowser := c.lastInput, c.lastBrowser
		exp := c.grant.GetExpiresAt().AsTime()
		c.mu.Unlock()
		switch {
		case now.Sub(lastBrowser) > browserSilence:
			c.finish(endBrowserGone)
			return
		case now.Sub(lastInput) > idle:
			c.finish(endIdle)
			return
		case now.After(exp):
			c.finish(endRevoked)
			return
		}
	}
}

// renewLoop renews the grant before expiry and applies the new flags to the
// running session (section 3.2). A deny ends the session with 4403.
func (c *channel) renewLoop() {
	d := c.h.d
	for {
		c.mu.Lock()
		g := c.grant
		c.mu.Unlock()
		at := g.GetRenewAfter().AsTime()
		if g.GetRenewAfter() == nil {
			iat, exp := g.GetIssuedAt().AsTime(), g.GetExpiresAt().AsTime()
			at = iat.Add(exp.Sub(iat) * 2 / 3)
		}
		wait := at.Sub(d.Now())
		if wait < 0 {
			wait = 0
		}
		select {
		case <-c.ended:
			return
		case <-time.After(wait):
		}
		for {
			res, err := d.Access.RenewGrant(c.ctx, &edgev1.RenewGrantRequest{
				SessionToken: c.token, ApplicationId: c.app.GetApplicationId(), PreviousJti: g.GetJti(), Context: c.rc,
			})
			if err != nil {
				if c.ctx.Err() != nil {
					return
				}
				if d.Metrics != nil {
					d.Metrics.Renewals.WithLabelValues("failure").Inc()
				}
				select {
				case <-c.ended:
					return
				case <-time.After(renewRetry):
				}
				continue // watch ends the session at grant expiry
			}
			ng := res.GetDecision().GetGrant()
			if ng == nil {
				if d.Metrics != nil {
					d.Metrics.Renewals.WithLabelValues("deny").Inc()
				}
				c.finish(endDenied)
				return
			}
			if d.Metrics != nil {
				d.Metrics.Renewals.WithLabelValues("allow").Inc()
			}
			c.mu.Lock()
			c.grant = ng
			f := c.filter
			c.mu.Unlock()
			f.SetFlags(Flags{Clipboard: ng.GetFlags().GetClipboard(), FileTransfer: ng.GetFlags().GetFileTransfer()})
			break
		}
	}
}

// close ends the channel: stream, recording, audit, metrics, WebSocket
// close (section 5).
func (c *channel) close(start time.Time) {
	c.cancel()
	e := c.endState()
	c.mu.Lock()
	stream, rec, started := c.stream, c.rec, c.started
	c.mu.Unlock()
	if stream != nil {
		_ = stream.Close()
	}
	// The close frame goes out first, so a revoked session ends within the
	// 2 seconds of IF-7 section 5 even while the recording waits for its
	// last acknowledgements (ADR-0029 decision 4).
	wsClosed := make(chan struct{})
	go func() {
		_ = c.ws.Close(e.code, e.text)
		close(wsClosed)
	}()
	if rec != nil {
		if err := rec.Close(context.Background(), e.reason, e.text); err != nil {
			c.h.log.Warn("remote: closing recording failed", "channel_id", c.id, "error", err)
		}
	}
	if started {
		c.auditSessionEnd(e, c.h.d.Now().Sub(start))
	}
	if m := c.h.d.Metrics; m != nil {
		m.Closes.WithLabelValues(strconv.Itoa(int(e.code))).Inc()
	}
	c.h.log.Info("remote: channel closed", "channel_id", c.id, "code", int(e.code), "reason", reasonName(e.reason))
	<-wsClosed
}

func (c *channel) baseEvent(action string) map[string]any {
	d := c.h.d
	c.mu.Lock()
	defer c.mu.Unlock()
	ev := map[string]any{
		"id":         uuid.Must(uuid.NewV7()).String(),
		"time":       d.Now().UTC().Format(recordingTimeLayout),
		"class":      "access",
		"action":     action,
		"outcome":    "success",
		"component":  "dataplane",
		"actor":      map[string]any{"type": "user", "id": c.session.GetUser().GetUserId()},
		"target":     map[string]any{"type": "application", "id": c.app.GetApplicationId()},
		"session_id": c.session.GetSessionId(),
		"request_id": requestIDOrNil(c.rc),
	}
	if ev["request_id"] == nil {
		delete(ev, "request_id")
	}
	src := map[string]any{}
	if ip := c.rc.GetClientIp(); ip != "" {
		src["ip"] = ip
	}
	if ua := c.rc.GetUserAgent(); ua != "" {
		if len(ua) > 1024 {
			ua = ua[:1024]
		}
		src["user_agent"] = ua
	}
	if len(src) > 0 {
		ev["source"] = src
	}
	return ev
}

func requestIDOrNil(rc *edgev1.RequestContext) any {
	if id := rc.GetRequestId(); id != "" {
		return id
	}
	return nil
}

func (c *channel) emit(ev map[string]any) {
	if c.h.d.Audit == nil {
		return
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	c.h.d.Audit(&commonv1.AuditRecord{EventId: ev["id"].(string), EventJson: raw})
}

func (c *channel) auditSessionStart() {
	c.mu.Lock()
	c.started = true
	c.mu.Unlock()
	ev := c.baseEvent("session_start")
	ev["details"] = map[string]any{"protocol": protocolName(c.app.GetProtocol()), "channel_id": c.id}
	c.emit(ev)
}

func (c *channel) auditSessionEnd(e endState, dur time.Duration) {
	ev := c.baseEvent("session_end")
	if e.code != CloseNormal {
		ev["outcome"] = "failure"
	}
	details := map[string]any{"reason": reasonName(e.reason), "duration_ms": dur.Milliseconds(), "channel_id": c.id}
	c.mu.Lock()
	if e == endTargetError {
		details["target_error"] = c.targetErr
		details["target_status"] = c.targetStatus
	}
	c.mu.Unlock()
	ev["details"] = details
	c.emit(ev)
}

// guacStatusNames are the Guacamole protocol status codes a target error
// may carry. The ray is untrusted (section 8): only a code from this
// set reaches the audit event, and the status name is derived from the code,
// never copied from the ray's message text (FR-AUD-01).
var guacStatusNames = map[int]string{
	0x0100: "unsupported",
	0x0200: "server_error",
	0x0201: "server_busy",
	0x0202: "upstream_timeout",
	0x0203: "upstream_error",
	0x0204: "resource_not_found",
	0x0205: "resource_conflict",
	0x0206: "resource_closed",
	0x0207: "upstream_not_found",
	0x0208: "upstream_unavailable",
	0x0209: "session_conflict",
	0x020A: "session_timeout",
	0x020B: "session_closed",
	0x0300: "client_bad_request",
	0x0301: "client_unauthorized",
	0x0303: "client_forbidden",
	0x0308: "client_timeout",
	0x030D: "client_overrun",
	0x030F: "client_bad_type",
	0x031D: "client_too_many",
}

const statusServerError = 0x0200

// targetStatus maps the status argument of a relayed `error` to a known
// Guacamole status code and its name; anything else is SERVER_ERROR.
func targetStatus(arg string) (int, string) {
	code, err := strconv.Atoi(arg)
	if name, ok := guacStatusNames[code]; err == nil && ok {
		return code, name
	}
	return statusServerError, guacStatusNames[statusServerError]
}

// noteDroppedPrompt logs a `required` the filter dropped (IF-7 section
// 3.2): guacd then waits for an answer that never comes, so the session
// shows nothing although the channel stays open. With stored credentials
// this means guacd did not get a value it needs, usually an empty stored
// password (FR-ACC-06). Only parameter names from the promptable set are
// logged, never values.
func (c *channel) noteDroppedPrompt(in guac.Instruction) {
	c.mu.Lock()
	first := !c.promptLogged
	c.promptLogged = true
	c.mu.Unlock()
	if !first {
		return
	}
	names := make([]string, 0, len(in.Args))
	for _, a := range in.Args {
		if promptable[a] {
			names = append(names, a)
		} else {
			names = append(names, "other")
		}
	}
	c.h.log.Warn("remote: target asked for credentials, prompt dropped (stored credentials incomplete or prompting not allowed)",
		"channel_id", c.id, "application_id", c.app.GetApplicationId(), "parameters", names)
}

// noteTargetError keeps the first `error` instruction from the ray
// (Guacamole status code and name) for the session end and logs it, so a
// refused target connection is visible to operators. The free-text message
// is only logged, shortened and escaped by the structured logger.
func (c *channel) noteTargetError(in guac.Instruction) {
	status, name := targetStatus(in.Arg(1))
	msg := []rune(in.Arg(0))
	if len(msg) > 200 {
		msg = msg[:200]
	}
	c.mu.Lock()
	first := c.targetStatus == 0
	if first {
		c.targetErr, c.targetStatus = name, status
	}
	c.mu.Unlock()
	if first {
		c.h.log.Info("remote: target reported an error", "channel_id", c.id, "application_id", c.app.GetApplicationId(), "status", status, "status_name", name, "message", string(msg))
	}
}
