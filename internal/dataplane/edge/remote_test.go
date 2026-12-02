package edge_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

// remoteParameters returns test connection parameters for a remote grant.
// The data plane does not verify the signature (the ray does).
func remoteParameters(g *edgev1.AccessGrant) *commonv1.SignedMessage {
	payload, _ := proto.Marshal(&tunnelv1.RemoteConnectionParameters{
		ApplicationId: g.GetApplicationId(), GrantJti: g.GetJti(), Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_TELNET,
		CredentialsMode: tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_STORED,
	})
	return &commonv1.SignedMessage{PayloadType: "zeroray.tunnel.v1.RemoteConnectionParameters", Payload: payload,
		KeyId: "TEST-ONLY-key-id-00001", Signature: make([]byte, 64)}
}

// fakeGuacd is the ray end of a remote stream: it records the
// instructions it receives and can send instructions to the browser.
type fakeGuacd struct {
	mu    sync.Mutex
	conns []net.Conn
	got   chan guac.Instruction
}

func newFakeGuacd() *fakeGuacd { return &fakeGuacd{got: make(chan guac.Instruction, 64)} }

func (g *fakeGuacd) serve(c net.Conn) {
	g.mu.Lock()
	g.conns = append(g.conns, c)
	g.mu.Unlock()
	r := guac.NewReader(c, 0)
	for {
		in, err := r.Read()
		if err != nil {
			return
		}
		g.got <- in
	}
}

func (g *fakeGuacd) expect(t *testing.T, op string) guac.Instruction {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case in := <-g.got:
			if in.Opcode == op {
				return in
			}
		case <-timeout:
			t.Fatalf("ray did not receive %q", op)
		}
	}
}

// remoteBrowser is an IF-7 client.
type remoteBrowser struct {
	t  *testing.T
	ws *websocket.Conn
	ch chan guac.Instruction
	cl chan websocket.CloseError
}

// dialRemote opens the IF-7 channel through the edge listener.
func (h *harness) dialRemote(app, origin, token string) (*remoteBrowser, int, error) {
	h.t.Helper()
	c := h.client(false)
	hdr := http.Header{}
	hdr.Set("Origin", origin)
	if token != "" {
		login(c, token)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, res, err := websocket.Dial(ctx, "wss://"+portalHost+"/remote/v1/connect?application="+app, &websocket.DialOptions{
		HTTPClient: c, HTTPHeader: hdr, Subprotocols: []string{remote.Subprotocol},
	})
	code := 0
	if res != nil {
		code = res.StatusCode
		if res.Body != nil {
			_ = res.Body.Close()
		}
	}
	if err != nil {
		return nil, code, err
	}
	b := &remoteBrowser{t: h.t, ws: ws, ch: make(chan guac.Instruction, 256), cl: make(chan websocket.CloseError, 1)}
	ws.SetReadLimit(1 << 20)
	go b.readLoop()
	h.t.Cleanup(func() { _ = ws.CloseNow() })
	return b, code, nil
}

func (b *remoteBrowser) readLoop() {
	for {
		_, msg, err := b.ws.Read(context.Background())
		if err != nil {
			var ce websocket.CloseError
			if !errors.As(err, &ce) {
				ce = websocket.CloseError{Code: -1, Reason: err.Error()}
			}
			b.cl <- ce
			close(b.ch)
			return
		}
		ins, err := guac.ParseMessage(msg, 0)
		if err != nil {
			b.t.Errorf("unparsable server message %q", msg)
			continue
		}
		for _, in := range ins {
			b.ch <- in
		}
	}
}

func (b *remoteBrowser) send(ins ...guac.Instruction) {
	b.t.Helper()
	var buf []byte
	for _, in := range ins {
		buf = append(buf, in.Raw...)
	}
	if err := b.ws.Write(context.Background(), websocket.MessageText, buf); err != nil {
		b.t.Fatalf("browser write: %v", err)
	}
}

func (b *remoteBrowser) expect(op string, args ...string) guac.Instruction {
	b.t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case in, ok := <-b.ch:
			if !ok {
				b.t.Fatalf("channel closed while waiting for %s %v: %+v", op, args, <-b.cl)
			}
			if in.Opcode != op {
				continue
			}
			match := true
			for i, a := range args {
				match = match && in.Arg(i) == a
			}
			if match {
				return in
			}
		case <-timeout:
			b.t.Fatalf("timeout waiting for %s %v", op, args)
		}
	}
}

func (b *remoteBrowser) closed(within time.Duration) websocket.CloseError {
	b.t.Helper()
	timeout := time.After(within)
	for {
		select {
		case <-b.ch:
		case ce := <-b.cl:
			return ce
		case <-timeout:
			b.t.Fatalf("channel not closed within %s", within)
		}
	}
}

// connectRemote runs the IF-7 lifecycle through the edge up to `connected`.
func connectRemote(t *testing.T, h *harness, g *fakeGuacd) *remoteBrowser {
	t.Helper()
	h.tunnels.mu.Lock()
	h.tunnels.raw[telnetID] = g.serve
	h.tunnels.mu.Unlock()
	b, _, err := h.dialRemote(telnetID, "https://"+portalHost, aliceToken)
	if err != nil {
		t.Fatal(err)
	}
	b.expect("")
	b.send(guac.New("size", "1280", "720", "96"))
	b.expect("zeroray-status", "authorizing")
	b.expect("zeroray-status", "connected")
	return b
}

// auditSink records the audit events the edge reports over
// TelemetryService.ReportEvents and acknowledges every batch.
type auditSink struct {
	mu      sync.Mutex
	records []*commonv1.AuditRecord
}

func (s *auditSink) install(api *fakes.Edge) {
	api.Handle(edgev1.TelemetryService_ReportEvents_FullMethodName, fakes.ClientStream(
		func(_ context.Context, recv func() (*edgev1.ReportEventsRequest, error)) (*edgev1.ReportEventsResponse, error) {
			var n uint64
			for {
				req, err := recv()
				if err != nil {
					return &edgev1.ReportEventsResponse{BatchesPersisted: n}, nil
				}
				s.mu.Lock()
				for _, ev := range req.GetEvents() {
					if a := ev.GetAudit(); a != nil {
						s.records = append(s.records, a)
					}
				}
				s.mu.Unlock()
				n++
			}
		}))
}

func (s *auditSink) count(substr string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.records {
		if strings.Contains(string(r.GetEventJson()), substr) {
			n++
		}
	}
	return n
}

func (s *auditSink) has(substr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if strings.Contains(string(r.GetEventJson()), substr) {
			return true
		}
	}
	return false
}

// TestRemoteChannelMounted covers FR-ACC-03 (WS4 part): the IF-7 channel
// is served on the portal host under /remote/v1/, relays the size to the
// ray stream opened with the signed parameters, and refuses foreign
// origins.
func TestRemoteChannelMounted(t *testing.T) {
	h := newHarness(t)
	if _, code, err := h.dialRemote(telnetID, "https://evil.example.net", aliceToken); err == nil || code != http.StatusForbidden {
		t.Fatalf("foreign origin: code %d, err %v; want 403", code, err)
	}
	g := newFakeGuacd()
	b := connectRemote(t, h, g)
	if size := g.expect(t, "size"); size.Arg(0) != "1280" || size.Arg(1) != "720" {
		t.Fatalf("ray got size %v", size.Args)
	}
	h.tunnels.mu.Lock()
	open := h.tunnels.opens[len(h.tunnels.opens)-1]
	h.tunnels.mu.Unlock()
	if open.GetStreamType() != tunnelv1.StreamType_STREAM_TYPE_REMOTE || open.GetRemoteParameters() == nil || open.GetAccessGrant() == "" {
		t.Fatalf("stream open %v", open)
	}
	b.send(guac.New("key", "65", "1"))
	g.expect(t, "key")
}

// TestRemoteChannelRevocation covers FR-ACC-03 and the WS4 criterion "a
// revocation closes all streams of the session within 2 seconds": a
// WatchRevocations batch reaches the remote channels as well as the HTTP
// streams.
func TestRemoteChannelRevocation(t *testing.T) {
	h := newHarness(t)
	b := connectRemote(t, h, newFakeGuacd())
	now := time.Now()
	h.revs <- &edgev1.WatchRevocationsResponse{Revocations: []*edgev1.Revocation{{
		Sequence: 9, Target: &edgev1.Revocation_SessionTokenSha256{SessionTokenSha256: sessionHash(aliceToken)}, SessionId: aliceSessID,
		Reason: edgev1.RevocationReason_REVOCATION_REASON_SESSION_TERMINATED, RevokedAt: timestamppbNow(now), KeepUntil: timestamppbNow(now.Add(330 * time.Second)),
	}}}
	if ce := b.closed(2 * time.Second); ce.Code != remote.CloseForbidden {
		t.Fatalf("close %v, want %d", ce, remote.CloseForbidden)
	}
}

// TestRemoteChannelShutdown covers IF-7 section 5: on data plane shutdown
// open channels close with 1001.
func TestRemoteChannelShutdown(t *testing.T) {
	h := newHarness(t)
	b := connectRemote(t, h, newFakeGuacd())
	h.stop()
	if ce := b.closed(5 * time.Second); ce.Code != remote.CloseGoingAway {
		t.Fatalf("close %v, want 1001", ce)
	}
}

// TestRemoteChannelAudit covers FR-AUD-01 (data plane part): the channel's
// access.session_start and access.session_end events reach the control
// plane over TelemetryService.ReportEvents.
func TestRemoteChannelAudit(t *testing.T) {
	sink := &auditSink{}
	h := newHarness(t, func(h *harness, _ *edge.Options) { sink.install(h.api) })
	b := connectRemote(t, h, newFakeGuacd())
	waitFor(t, 5*time.Second, func() bool { return sink.has(`"action":"session_start"`) })
	_ = b.ws.Close(websocket.StatusNormalClosure, "")
	waitFor(t, 5*time.Second, func() bool { return sink.has(`"action":"session_end"`) })
}

// TestRemoteChannelSessionEndOnShutdown covers FR-AUD-01: a graceful
// data plane shutdown closes the open remote channels with 1001 and their
// access.session_end events still reach ReportEvents before the reporter
// stops.
func TestRemoteChannelSessionEndOnShutdown(t *testing.T) {
	sink := &auditSink{}
	h := newHarness(t, func(h *harness, _ *edge.Options) { sink.install(h.api) })
	b1 := connectRemote(t, h, newFakeGuacd())
	b2 := connectRemote(t, h, newFakeGuacd())
	waitFor(t, 5*time.Second, func() bool { return sink.count(`"action":"session_start"`) == 2 })
	h.stop()
	for _, b := range []*remoteBrowser{b1, b2} {
		if ce := b.closed(5 * time.Second); ce.Code != remote.CloseGoingAway {
			t.Fatalf("close %v, want 1001", ce)
		}
	}
	if n := sink.count(`"action":"session_end"`); n != 2 {
		t.Fatalf("%d session_end events reached ReportEvents after shutdown, want 2", n)
	}
}

// TestRemoteChannelVerifiesGrants covers the data plane grant check of
// IF-5 access-grant.md section 3 for the IF-7 path (the ray's check
// on stream open is the NFR-SEC-03 counterpart): a grant from Authorize
// that the data plane cannot verify (signed with an unknown key) or that
// names another session or another client context (ctx claim, section
// 2.1) ends the channel with 4403 before any tunnel
// stream is opened.
func TestRemoteChannelVerifiesGrants(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*harness)
	}{
		{"unknown key", func(h *harness) {
			_, k, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			h.signKey = k
		}},
		{"other session", func(h *harness) { h.grantSID = "0193a6f0-2c11-7d4e-8b9a-5f1e2d3c4bff" }},
		{"other client context", func(h *harness) { h.grantCtx = "d8p6aad_ku7gUDsp80tzDkhxwo_k0iCFcT_5hboKGJY" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, func(h *harness, _ *edge.Options) { tc.setup(h) })
			g := newFakeGuacd()
			h.tunnels.mu.Lock()
			h.tunnels.raw[telnetID] = g.serve
			h.tunnels.mu.Unlock()
			b, _, err := h.dialRemote(telnetID, "https://"+portalHost, aliceToken)
			if err != nil {
				t.Fatal(err)
			}
			b.expect("")
			b.send(guac.New("size", "1280", "720", "96"))
			b.expect("zeroray-status", "authorizing")
			if ce := b.closed(5 * time.Second); ce.Code != remote.CloseForbidden {
				t.Fatalf("close %v, want 4403", ce)
			}
			if n := h.tunnels.openCount(); n != 0 {
				t.Fatalf("%d tunnel streams opened with an unverified grant", n)
			}
		})
	}
}
