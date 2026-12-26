package remote

import (
	"crypto/sha256"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

// IF-7 section 1: the upgrade is refused with an HTTP status for a foreign
// origin and a missing subprotocol (cross-site WebSocket hijacking defense).
func TestUpgradeChecks_FR_ACC_03(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	hdr := http.Header{}
	hdr.Set("Origin", "https://evil.example")
	hdr.Set("Cookie", "__Host-zeroray_session="+testToken)
	if _, code, err := hs.dial("?application="+testAppID, hdr); err == nil || code != http.StatusForbidden {
		t.Fatalf("foreign origin: status %d, err %v", code, err)
	}
	req, _ := http.NewRequest(http.MethodGet, hs.srv.URL+"/remote/v1/connect?application="+testAppID, nil)
	req.Header.Set("Origin", testOrigin)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing subprotocol: %d", res.StatusCode)
	}
}

// IF-7 section 3 step 2: a first instruction other than a valid handshake
// size closes the channel with 4400.
func TestFirstInstructionMustBeSize_FR_ACC_03(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	b, _, err := hs.dial("?application="+testAppID, nil)
	if err != nil {
		t.Fatal(err)
	}
	b.expect("")
	b.send(guac.New("key", "65", "1"))
	if ce := b.closed(15 * time.Second); ce.Code != CloseProtocol {
		t.Fatalf("close %v", ce)
	}
}

// No session cookie closes with 4401; an unknown application with 4403.
func TestAuthorizationCloses_FR_ACC_03(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	hdr := http.Header{}
	hdr.Set("Origin", testOrigin)
	b, _, err := hs.dial("?application="+testAppID, hdr)
	if err != nil {
		t.Fatal(err)
	}
	b.send(guac.New("size", "1280", "720", "96"))
	if ce := b.closed(15 * time.Second); ce.Code != CloseUnauthorized {
		t.Fatalf("no cookie: %v", ce)
	}
	b, _, err = hs.dial("?application=0193a3e5-6c1e-7a40-9b6e-000000000000", nil)
	if err != nil {
		t.Fatal(err)
	}
	b.send(guac.New("size", "1280", "720", "96"))
	if ce := b.closed(15 * time.Second); ce.Code != CloseForbidden {
		t.Fatalf("unknown application: %v", ce)
	}
}

// A refusal of the per-user decision limit (section 8.3) after the upgrade
// closes with 4429, which the client may retry, not with 4500 (#376). No
// session started, so no session_end is audited.
func TestRateLimitedAuthorizeCloses4429_FR_ACC_03_FR_POL_01(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	hs.rateLimit.Store(true)
	b, _, err := hs.dial("?application="+testAppID, nil)
	if err != nil {
		t.Fatal(err)
	}
	b.send(guac.New("size", "1280", "720", "96"))
	ce := b.closed(15 * time.Second)
	if ce.Code != CloseRateLimited || ce.Reason != "too many requests" {
		t.Fatalf("close %v, want 4429 too many requests", ce)
	}
	if n := hs.conn.openCount(); n != 0 {
		t.Fatalf("%d streams opened after a rate-limited authorization", n)
	}
	if n := hs.authN.Load(); n != 1 {
		t.Fatalf("Authorize called %d times, want 1", n)
	}
	time.Sleep(100 * time.Millisecond)
	if ev := hs.events("session_end"); len(ev) != 0 {
		t.Fatalf("session_end audited for a channel that never started: %v", ev)
	}
}

// A full recorded session: notice and acknowledgement before any stream,
// input reaches the ray, display reaches the browser, and the
// recording decrypts into a well-formed IF-10 file with offsets that never
// decrease (FR-REC-01, FR-REC-02, FR-ACC-03, FR-ACC-08).
func TestRecordedSession_FR_REC_01_FR_REC_02(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_REQUIRED)
	b, _, err := hs.dial("?application="+testAppID, nil)
	if err != nil {
		t.Fatal(err)
	}
	b.expect("")
	b.send(guac.New("size", "1280", "720", "96"))
	b.expect("zeroray-recording", "required", "notice")
	time.Sleep(100 * time.Millisecond)
	if n := hs.conn.openCount(); n != 0 {
		t.Fatalf("stream opened before the notice was acknowledged (%d)", n)
	}
	b.send(guac.New("zeroray-recording-ack", "required"))
	b.expect("zeroray-recording", "required", "active")
	b.expect("zeroray-status", "connected")

	<-hs.conn.gotSize
	if got := hs.conn.size.String(); got != "4.size,4.1280,3.720,2.96;" {
		t.Fatalf("initial size on the stream: %q", got)
	}
	b.send(guac.New("key", "65", "1"), guac.New("key", "65", "0"), guac.New("mouse", "10", "20", "1"))
	hs.conn.waitReceived(t, "mouse")
	hs.conn.send(t, guac.New("size", "0", "1280", "720"), guac.New("rect", "0", "0", "0", "10", "10"), guac.New("sync", "5000"))
	b.expect("rect")
	if s := b.expect("sync"); s.Arg(0) != "5000" {
		t.Fatalf("live sync changed: %s", s)
	}
	time.Sleep(20 * time.Millisecond)
	hs.conn.send(t, guac.New("sync", "5050"))
	b.expect("sync", "5050")
	b.send(guac.New("disconnect"))
	if ce := b.closed(10 * time.Second); ce.Code != CloseNormal {
		t.Fatalf("close %v", ce)
	}

	waitFor(t, func() bool { return hs.store.closeReq() != nil })
	cr := hs.store.closeReq()
	if cr.GetReason() != edgev1.RecordingCloseReason_RECORDING_CLOSE_REASON_USER_DISCONNECT {
		t.Fatalf("close reason %v", cr.GetReason())
	}
	failures, nchunks := hs.store.stats()
	if len(failures) > 0 {
		t.Fatalf("store failures: %v", failures)
	}
	file := hs.store.file()
	recIns, err := guac.ParseMessage([]byte(file), 0)
	if err != nil {
		t.Fatalf("recording does not parse: %v\n%s", err, file)
	}
	if recIns[0].Opcode != "zeroray-recording-header" || recIns[0].Arg(0) != "1" || recIns[0].Arg(5) != "ssh" || recIns[0].Arg(6) != "required" || recIns[0].Arg(2) != testSessID {
		t.Fatalf("header %s", recIns[0])
	}
	last := recIns[len(recIns)-1]
	if last.Opcode != "zeroray-recording-end" || last.Arg(0) != "user_disconnect" || recIns[len(recIns)-2].Opcode != "sync" {
		t.Fatalf("end %s / %s", recIns[len(recIns)-2], last)
	}
	var prev int64 = -1
	var keys, syncs int
	for _, in := range recIns {
		switch in.Opcode {
		case "sync":
			syncs++
			var off int64
			for _, c := range in.Arg(0) {
				off = off*10 + int64(c-'0')
			}
			if off < prev {
				t.Fatalf("offsets decrease: %d after %d", off, prev)
			}
			if in.Arg(0) == "5000" {
				t.Fatal("server timestamp leaked into the recording")
			}
			prev = off
		case "key":
			keys++
		case "size":
			if len(in.Args) == 2 {
				t.Fatal("browser size recorded")
			}
		}
	}
	if keys != 2 || syncs < 3 {
		t.Fatalf("keys %d, syncs %d\n%s", keys, syncs, file)
	}
	if int(cr.GetFinalChunkCount()) != nchunks {
		t.Fatalf("final chunk count %d, stored %d", cr.GetFinalChunkCount(), nchunks)
	}
	// The end event is written after CloseRecording returns.
	waitFor(t, func() bool { return len(hs.events("session_end")) == 1 })
	starts, ends := hs.events("session_start"), hs.events("session_end")
	if len(starts) != 1 || len(ends) != 1 || ends[0]["details"].(map[string]any)["reason"] != "user_disconnect" {
		t.Fatalf("audit start %v end %v", starts, ends)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

// The browser cannot influence the target, port, credentials or any
// connection parameter: query parameters are ignored, the StreamOpen
// carries the signed parameters unchanged, and forged handshake
// instructions never reach the ray (FR-ACC-03, FR-ACC-06, section
// 8.4).
func TestForgedHandshakeCannotChangeTarget_FR_ACC_06(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	b, _, err := hs.dial("?application="+testAppID+"&hostname=evil.example&port=22&username=root", nil)
	if err != nil {
		t.Fatal(err)
	}
	b.expect("")
	b.send(guac.New("size", "1280", "720", "96"))
	b.expect("zeroray-status", "connected")
	b.send(
		guac.New("select", "ssh"),
		guac.New("connect", "VERSION_1_5_0", "evil.example", "22", "root", "hunter2"),
		guac.New("args", "hostname"),
		guac.New("argv", "1", "text/plain", "hostname"),
		guac.New("blob", "1", "ZXZpbC5leGFtcGxl"),
		guac.New("argv", "2", "text/plain", "password"),
		guac.New("name", "attacker"),
		guac.New("nop"),
	)
	hs.conn.waitReceived(t, "nop")
	for _, op := range hs.conn.receivedOpcodes() {
		if op != "nop" {
			t.Fatalf("ray received forged %q", op)
		}
	}
	if len(hs.conn.opens) != 1 {
		t.Fatalf("stream opens: %d", len(hs.conn.opens))
	}
	open := hs.conn.opens[0]
	want := hs.allow(testAppID).GetRemoteParameters()
	var got, wantP tunnelv1.RemoteConnectionParameters
	_ = proto.Unmarshal(open.GetRemoteParameters().GetPayload(), &got)
	_ = proto.Unmarshal(want.GetPayload(), &wantP)
	got.GrantJti, wantP.GrantJti = "", ""
	if open.GetApplicationId() != testAppID || open.GetStreamType() != tunnelv1.StreamType_STREAM_TYPE_REMOTE || !proto.Equal(&got, &wantP) {
		t.Fatalf("stream open differs from the signed parameters: %v", open)
	}
	// The refused argv streams are answered with ack 771.
	if ack := b.expect("ack", "1"); ack.Arg(2) != statusForbidden {
		t.Fatalf("argv refusal %s", ack)
	}
}

// With clipboard disabled the browser's clipboard is refused and never
// reaches the ray, and the server's clipboard never reaches the
// browser (FR-ACC-05).
func TestClipboardDisabledEndToEnd_FR_ACC_05(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	b := hs.connect()
	b.send(guac.New("clipboard", "3", "text/plain"), guac.New("blob", "3", "c2VjcmV0"), guac.New("end", "3"), guac.New("nop"))
	if ack := b.expect("ack", "3"); ack.Arg(2) != statusForbidden {
		t.Fatalf("ack %s", ack)
	}
	hs.conn.waitReceived(t, "nop")
	for _, op := range hs.conn.receivedOpcodes() {
		if op != "nop" {
			t.Fatalf("ray received %q", op)
		}
	}
	hs.conn.send(t, guac.New("clipboard", "7", "text/plain"), guac.New("blob", "7", "c2VjcmV0"), guac.New("end", "7"), guac.New("rect", "0", "0", "0", "1", "1"))
	b.expect("rect")
	ack := hs.conn.waitReceived(t, "ack")
	if ack.Arg(0) != "7" || ack.Arg(2) != statusForbidden {
		t.Fatalf("ray ack %s", ack)
	}
}

// A pushed revocation ends the session within 2 seconds with 4403
// (IF-7 section 5, FR-ACC-03 acceptance criterion of WS6).
func TestRevocationEndsSessionWithin2s_FR_ACC_03(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_ON)
	b := hs.connect()
	sum := sha256.Sum256([]byte(testToken))
	start := time.Now()
	hs.h.ApplyRevocations([]*edgev1.Revocation{{Target: &edgev1.Revocation_SessionTokenSha256{SessionTokenSha256: sum[:]}, Reason: edgev1.RevocationReason_REVOCATION_REASON_SESSION_TERMINATED}})
	ce := b.closed(revocationGrace)
	if ce.Code != CloseForbidden {
		t.Fatalf("close %v", ce)
	}
	if d := time.Since(start); d > revocationGrace {
		t.Fatalf("closed after %s", d)
	}
	waitFor(t, func() bool { return len(hs.events("session_end")) == 1 })
	if r := hs.events("session_end")[0]["details"].(map[string]any)["reason"]; r != "revoked" {
		t.Fatalf("reason %v", r)
	}
}

// The ray enforces the same revocation and can close the stream a moment
// before the data plane applies it (policy change while a session is
// open). The channel still ends as revoked (4403), not as a target close,
// and within 2 seconds of the revocation's receipt (FR-ACC-03, FR-POL-07).
func TestRevocationAfterRayClosedStreamEndsAsRevoked_FR_ACC_03_FR_POL_07(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	b := hs.connect()
	hs.conn.close(t)
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	hs.h.ApplyRevocations([]*edgev1.Revocation{{Target: &edgev1.Revocation_ApplicationId{ApplicationId: testAppID}, Reason: edgev1.RevocationReason_REVOCATION_REASON_POLICY_CHANGED}})
	ce := b.closed(revocationGrace)
	if ce.Code != CloseForbidden {
		t.Fatalf("close %v, want %d", ce, CloseForbidden)
	}
	if d := time.Since(start); d > revocationGrace {
		t.Fatalf("closed after %s", d)
	}
	waitFor(t, func() bool { return len(hs.events("session_end")) == 1 })
	if r := hs.events("session_end")[0]["details"].(map[string]any)["reason"]; r != "revoked" {
		t.Fatalf("reason %v", r)
	}
}

// A target that ends normally (guacd's `disconnect`, then the stream
// closes) is not held back by the wait for a revocation (FR-ACC-03).
func TestCleanTargetEndIsNotDelayed_FR_ACC_03(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	b := hs.connect()
	hs.conn.send(t, guac.New("disconnect"))
	b.expect("disconnect")
	start := time.Now()
	hs.conn.close(t)
	if ce := b.closed(revocationGrace); ce.Code != CloseNormal {
		t.Fatalf("close %v, want %d", ce, CloseNormal)
	}
	if d := time.Since(start); d >= revocationRace/2 {
		t.Fatalf("clean close took %s", d)
	}
}

// A grant renewal that is denied ends the session with 4403.
func TestRenewalDenyEndsSession_FR_ACC_03(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	hs.denyRenew.Store(true)
	b, _, err := hs.dial("?application="+testAppID, nil)
	if err != nil {
		t.Fatal(err)
	}
	hs.renewSoon.Store(true)
	b.send(guac.New("size", "1280", "720", "96"))
	if ce := b.closed(15 * time.Second); ce.Code != CloseForbidden {
		t.Fatalf("close %v", ce)
	}
}

// Mode required: when the first chunk is never acknowledged the session
// does not start (4412, FR-REC-01).
func TestRecordingRequiredBlocksStart_FR_REC_01(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_REQUIRED)
	hs.store.stallAt = 0
	b, _, err := hs.dial("?application="+testAppID, nil)
	if err != nil {
		t.Fatal(err)
	}
	b.send(guac.New("size", "1280", "720", "96"))
	b.expect("zeroray-recording", "required", "notice")
	b.send(guac.New("zeroray-recording-ack", "required"))
	if ce := b.closed(firstAckTimeout + 3*time.Second); ce.Code != CloseRecording {
		t.Fatalf("close %v", ce)
	}
	if hs.conn.openCount() != 0 {
		t.Fatal("stream opened although the recording did not start")
	}
}

// Mode required: when acknowledgements stop during the session, it ends
// with 4412 within 10 seconds of the ack timeout (FR-REC-01).
func TestRecordingRequiredEndsRunningSession_FR_REC_01(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_REQUIRED)
	hs.store.stallAt = 1
	hs.store.ackWait = time.Second
	b := hs.connect()
	start := time.Now()
	hs.conn.send(t, guac.New("rect", "0", "0", "0", "1", "1"), guac.New("sync", "1"))
	ce := b.closed(10 * time.Second)
	if ce.Code != CloseRecording {
		t.Fatalf("close %v", ce)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("ended after %s", d)
	}
}

// Mode on: a recording that cannot start does not block the session; the
// client is told the recording is interrupted (FR-REC-01, FR-REC-02).
func TestRecordingOnFailureContinues_FR_REC_02(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_ON)
	hs.store.openErr = errUnavailable
	b, _, err := hs.dial("?application="+testAppID, nil)
	if err != nil {
		t.Fatal(err)
	}
	b.send(guac.New("size", "1280", "720", "96"))
	b.expect("zeroray-recording", "on", "notice")
	b.send(guac.New("zeroray-recording-ack", "on"))
	b.expect("zeroray-recording", "on", "interrupted")
	b.expect("zeroray-status", "connected")
}

// CREDENTIALS_UNAVAILABLE triggers one fresh Authorize and retry; a second
// one closes with 4502 (remote-channel.md section 6.1, FR-ACC-06).
func TestCredentialsUnavailableRetriesOnce_FR_ACC_06(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	hs.conn.rejects = []tunnelv1.StreamRejectCode{tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_CREDENTIALS_UNAVAILABLE}
	hs.connect()
	if n := hs.authN.Load(); n != 2 {
		t.Fatalf("authorize calls %d, want 2", n)
	}

	hs2 := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	hs2.conn.rejects = []tunnelv1.StreamRejectCode{
		tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_CREDENTIALS_UNAVAILABLE,
		tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_CREDENTIALS_UNAVAILABLE,
	}
	b, _, err := hs2.dial("?application="+testAppID, nil)
	if err != nil {
		t.Fatal(err)
	}
	b.send(guac.New("size", "1280", "720", "96"))
	if ce := b.closed(15 * time.Second); ce.Code != CloseTargetDown {
		t.Fatalf("close %v", ce)
	}
}

// Idle timeout closes with 4408 (IF-7 section 5, FR-IDN-06).
func TestIdleTimeout_FR_IDN_06(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	hs.app.RemoteIdleTimeout = durationpbSeconds(1)
	b := hs.connect()
	// Keepalives do not count as input.
	go func() {
		for i := 0; i < 10; i++ {
			time.Sleep(200 * time.Millisecond)
			_ = b.ws.Write(t.Context(), websocket.MessageText, guac.New("", "ping", "1").Raw)
		}
	}()
	if ce := b.closed(15 * time.Second); ce.Code != CloseIdle {
		t.Fatalf("close %v", ce)
	}
}

// Prompted credentials and the session token never appear in the data
// plane logs; stored credentials never reach the browser (FR-ACC-06, IF-7
// section 6).
func TestNoSecretsInLogsOrBrowser_FR_ACC_06(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_ON)
	hs.mode = tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_PROMPT
	b := hs.connect()
	hs.conn.send(t, guac.New("required", "password"))
	b.expect("required", "password")
	b.send(guac.New("argv", "4", "text/plain", "password"), guac.New("blob", "4", "UFJPTVBURUQtU0VDUkVU"), guac.New("end", "4"))
	hs.conn.waitReceived(t, "end")
	b.send(guac.New("disconnect"))
	_ = b.closed(10 * time.Second)
	waitFor(t, func() bool { return hs.store.closeReq() != nil })
	logs := hs.logs.String()
	for _, secret := range []string{testToken, "UFJPTVBURUQtU0VDUkVU", "opaque-sealed-bytes", "v4.public"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("secret %q in logs:\n%s", secret, logs)
		}
		if strings.Contains(hs.store.file(), secret) {
			t.Fatalf("secret %q in the recording", secret)
		}
	}
}

// With stored credentials a `required` from guacd never reaches the
// browser (IF-7 section 3.2); the data plane logs it once, with parameter
// names only, because guacd then waits and the session draws nothing
// (FR-ACC-06, issue #107).
func TestStoredModeDroppedPromptIsLogged_FR_ACC_06(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	b := hs.connect()
	hs.conn.send(t, guac.New("required", "password", "TEST-ONLY-odd-name"))
	hs.conn.send(t, guac.New("required", "password"))
	hs.conn.send(t, guac.New("sync", "1"))
	b.expect("sync", "1")
	logs := hs.logs.String()
	if n := strings.Count(logs, "target asked for credentials"); n != 1 {
		t.Fatalf("dropped prompt logged %d times, want 1:\n%s", n, logs)
	}
	if !strings.Contains(logs, "parameters=\"[password other]\"") || strings.Contains(logs, "TEST-ONLY-odd-name") {
		t.Fatalf("dropped prompt log does not name only promptable parameters:\n%s", logs)
	}
}

// Shutdown and registration share one critical section: a channel that
// passed the draining check just before Shutdown is refused at
// registration instead of escaping the drain without its end, and new
// connects after Shutdown get 503 (FR-AUD-01).
func TestShutdownRefusesLateChannels_FR_AUD_01(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	late := &channel{h: hs.h}
	hs.h.Shutdown()
	if hs.h.add(late) {
		t.Fatal("channel registered after Shutdown")
	}
	hs.h.mu.Lock()
	n := len(hs.h.channels)
	hs.h.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d channels registered after Shutdown", n)
	}
	if _, status, err := hs.dial("?application="+testAppID, nil); err == nil || status != http.StatusServiceUnavailable {
		t.Fatalf("connect after Shutdown: status %d err %v", status, err)
	}
}

// A connect that passed the draining check when Shutdown begins is closed
// with 1001 by ServeHTTP and leaves no channel behind (FR-AUD-01).
func TestShutdownClosesLateConnect_FR_AUD_01(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	hs.h.beforeAdd = hs.h.Shutdown
	b, _, err := hs.dial("?application="+testAppID, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if ce := b.closed(15 * time.Second); ce.Code != CloseGoingAway {
		t.Fatalf("close %v, want 1001", ce)
	}
	hs.h.mu.Lock()
	n := len(hs.h.channels)
	hs.h.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d channels registered", n)
	}
	if got := hs.events("session_start"); len(got) != 0 {
		t.Fatalf("session started: %v", got)
	}
}

// A target that refuses the connection (guacd relays an `error`, for
// example an RDP security type the server does not accept) ends the
// session as a target failure, not a user disconnect, even though the
// browser disconnects after showing the error; the status reaches the
// session_end audit event (FR-AUD-01, FR-ACC-03).
func TestTargetErrorReachesSessionEnd_FR_AUD_01(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	b := hs.connect()
	hs.conn.send(t, guac.New("error", "Upstream error", "515"))
	if e := b.expect("error"); e.Arg(1) != "515" {
		t.Fatalf("error not relayed: %s", e)
	}
	b.send(guac.New("disconnect"))
	if ce := b.closed(15 * time.Second); ce.Code != CloseTargetDown {
		t.Fatalf("close %v, want %d", ce, CloseTargetDown)
	}
	waitFor(t, func() bool { return len(hs.events("session_end")) == 1 })
	end := hs.events("session_end")[0]
	d := end["details"].(map[string]any)
	if d["reason"] != "target_closed" || d["target_error"] != "upstream_error" || d["target_status"] != float64(515) || end["outcome"] != "failure" {
		t.Fatalf("session_end %v", end)
	}
}

// The ray is untrusted: a status outside the Guacamole code set (for
// example beyond the IF-8 integer range) or an arbitrary message never
// reaches the audit event as such, so session_end cannot be suppressed by a
// ray (FR-AUD-01, section 8).
func TestTargetStatusSanitized_FR_AUD_01(t *testing.T) {
	for _, tc := range []struct {
		arg  string
		code int
		name string
	}{
		{"515", 0x0203, "upstream_error"},
		{"519", 0x0207, "upstream_not_found"},
		{"9007199254740993", 0x0200, "server_error"},
		{"-1", 0x0200, "server_error"},
		{"4095", 0x0200, "server_error"},
		{"", 0x0200, "server_error"},
		{"0x0203", 0x0200, "server_error"},
	} {
		code, name := targetStatus(tc.arg)
		if code != tc.code || name != tc.name {
			t.Errorf("targetStatus(%q) = %d %q, want %d %q", tc.arg, code, name, tc.code, tc.name)
		}
	}
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	b := hs.connect()
	hs.conn.send(t, guac.New("error", strings.Repeat("ž<script>", 50), "9007199254740993"))
	b.expect("error")
	b.send(guac.New("disconnect"))
	_ = b.closed(15 * time.Second)
	waitFor(t, func() bool { return len(hs.events("session_end")) == 1 })
	d := hs.events("session_end")[0]["details"].(map[string]any)
	if d["target_error"] != "server_error" || d["target_status"] != float64(512) {
		t.Fatalf("session_end details %v", d)
	}
}

// guacd closing the stream without an error is a plain target close, not a
// target error (FR-AUD-01).
func TestTargetClosedWithoutError_FR_AUD_01(t *testing.T) {
	hs := newHarness(t, edgev1.RecordingMode_RECORDING_MODE_OFF)
	b := hs.connect()
	hs.conn.close(t)
	if ce := b.closed(15 * time.Second); ce.Code != CloseNormal {
		t.Fatalf("close %v, want %d", ce, CloseNormal)
	}
	waitFor(t, func() bool { return len(hs.events("session_end")) == 1 })
	end := hs.events("session_end")[0]
	d := end["details"].(map[string]any)
	if d["reason"] != "target_closed" || end["outcome"] == "failure" {
		t.Fatalf("session_end details %v", d)
	}
	if _, ok := d["target_error"]; ok {
		t.Fatalf("target_error without a target error: %v", d)
	}
}
