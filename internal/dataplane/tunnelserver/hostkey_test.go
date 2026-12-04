package tunnelserver

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
)

type relayFixture struct {
	*fixture
	id  string
	c   *fakes.TunnelRay
	got chan *edgev1.TelemetryEvent
}

func startRelay(t *testing.T) *relayFixture {
	t.Helper()
	edge := fakes.StartEdgeAPI(t)
	got := make(chan *edgev1.TelemetryEvent, 10)
	edge.Handle(edgev1.TelemetryService_ReportEvents_FullMethodName, fakes.ClientStream(func(ctx context.Context, recv func() (*edgev1.ReportEventsRequest, error)) (*edgev1.ReportEventsResponse, error) {
		var n uint64
		for {
			r, err := recv()
			if err != nil {
				return &edgev1.ReportEventsResponse{BatchesPersisted: n}, nil
			}
			n++
			for _, e := range r.GetEvents() {
				if e.GetComponentState() != nil {
					continue // the replica's own state, not a relayed event
				}
				got <- e
			}
		}
	}))
	id := newID(t)
	f := newFixture(t, id)
	f.s.o.EdgeAPI = edge.Conn()
	go func() { _ = f.s.Run(f.ctx) }()
	return &relayFixture{fixture: f, id: id, c: f.connect(t, id), got: got}
}

// sshOpen is a remote StreamOpen whose (unverified) parameters name proto
// and carry pin.
func (f *relayFixture) sshOpen(t *testing.T, app, jti string, protocol commonv1.ApplicationProtocol, pin string) *tunnelv1.StreamOpen {
	t.Helper()
	payload, err := proto.Marshal(&tunnelv1.RemoteConnectionParameters{ApplicationId: app, GrantJti: jti, Protocol: protocol, SshHostKey: pin})
	if err != nil {
		t.Fatal(err)
	}
	return &tunnelv1.StreamOpen{
		StreamType: tunnelv1.StreamType_STREAM_TYPE_REMOTE, ApplicationId: app, RequestId: "req-ssh",
		AccessGrant:      f.pki.Grant(t, agenttest.GrantSpec{JTI: jti, App: app, CG: f.group}),
		RemoteParameters: &commonv1.SignedMessage{Payload: payload, KeyId: "AAAAAAAAAAAAAAAAAAAAAA", Signature: make([]byte, 64)},
	}
}

func hostKeyReport(app, jti string) *tunnelv1.SshHostKeyReport {
	return &tunnelv1.SshHostKeyReport{
		ApplicationId: app, GrantJti: jti, HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
		ObservedAt: timestamppb.Now(), CertificateSerial: "0a1b", Signature: []byte{0x30, 0x01}, ConfigRevision: 42,
	}
}

func (f *relayFixture) send(t *testing.T, r *tunnelv1.SshHostKeyReport) {
	t.Helper()
	if err := f.c.Send(&tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_SshHostKeyReport{SshHostKeyReport: r}}); err != nil {
		t.Fatal(err)
	}
}

func (f *relayFixture) expectRelayed(t *testing.T, want *tunnelv1.SshHostKeyReport) {
	t.Helper()
	select {
	case e := <-f.got:
		r := e.GetSshHostKeyReport()
		if e.GetRelayedFromRayId() != f.id || r == nil {
			t.Fatalf("relayed %v", e)
		}
		if r.GetApplicationId() != want.GetApplicationId() || r.GetGrantJti() != want.GetGrantJti() || r.GetHostKey() != want.GetHostKey() ||
			!proto.Equal(r.GetObservedAt(), want.GetObservedAt()) || r.GetCertificateSerial() != want.GetCertificateSerial() || string(r.GetSignature()) != string(want.GetSignature()) ||
			r.GetConfigRevision() != want.GetConfigRevision() {
			t.Fatalf("report changed in relay: %v", r)
		}
	case <-time.After(wait):
		t.Fatal("report not relayed")
	}
}

func (f *relayFixture) expectNothing(t *testing.T) {
	t.Helper()
	select {
	case e := <-f.got:
		t.Fatalf("unexpected event relayed: %v", e)
	case <-time.After(200 * time.Millisecond):
	}
	select {
	case <-f.c.Done():
		t.Fatal("tunnel closed after a host key report")
	default:
	}
	f.waitTunnels(t, f.id, 1)
}

// TestSSHHostKeyReportRelay_FR_ACC_03 checks ADR-0050 decision 4: a
// ray's SshHostKeyReport for a first-use SSH stream the data plane
// opened on that tunnel, with the same application and grant, is relayed
// unchanged as TelemetryEvent.ssh_host_key_report attributed to the
// tunnel's ray; a report for another grant or a second report for the
// same stream is dropped, and in every case the tunnel stays open.
func TestSSHHostKeyReportRelay_FR_ACC_03(t *testing.T) {
	f := startRelay(t)
	app, jti := newID(t), newID(t)
	conn, res, err := f.s.OpenStream(t.Context(), f.group, f.sshOpen(t, app, jti, commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, ""))
	if err != nil || conn == nil {
		t.Fatalf("OpenStream: %v %v", res, err)
	}
	defer func() { _ = conn.Close() }()
	f.send(t, hostKeyReport(app, newID(t))) // another grant: dropped
	want := hostKeyReport(app, jti)
	f.send(t, want)
	f.send(t, want) // second report for the same stream: dropped
	f.expectRelayed(t, want)
	f.expectNothing(t)
}

// TestSSHHostKeyReportBeforeAccept_FR_ACC_03 is the regression test for a
// report that overtakes the StreamAccept: the ray sends the report on
// the control stream before its accept reaches the data plane. It is still
// relayed, because the stream is recorded before StreamOpen is written.
func TestSSHHostKeyReportBeforeAccept_FR_ACC_03(t *testing.T) {
	f := startRelay(t)
	app, jti := newID(t), newID(t)
	want := hostKeyReport(app, jti)
	f.c.OnStreamOpen(func(open *tunnelv1.StreamOpen) (*tunnelv1.StreamOpenResult, func(net.Conn)) {
		f.send(t, want)
		time.Sleep(100 * time.Millisecond) // let the data plane process the report first
		return &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Accept{Accept: &tunnelv1.StreamAccept{RayId: f.id}}}, nil
	})
	conn, res, err := f.s.OpenStream(t.Context(), f.group, f.sshOpen(t, app, jti, commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, ""))
	if err != nil || conn == nil {
		t.Fatalf("OpenStream: %v %v", res, err)
	}
	defer func() { _ = conn.Close() }()
	f.expectRelayed(t, want)
}

// TestSSHHostKeyReportOnlyFirstUse_FR_ACC_03 checks that only accepted
// first-use SSH streams are expected to report: a rejected stream, a
// stream with a pinned key and a non-SSH remote stream relay nothing.
func TestSSHHostKeyReportOnlyFirstUse_FR_ACC_03(t *testing.T) {
	f := startRelay(t)
	app := newID(t)
	rejected, pinned, rdp := newID(t), newID(t), newID(t)
	f.c.OnStreamOpen(func(open *tunnelv1.StreamOpen) (*tunnelv1.StreamOpenResult, func(net.Conn)) {
		if open.GetAccessGrant() == "" || grantJTI(open.GetAccessGrant()) == rejected {
			return &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Reject{Reject: &tunnelv1.StreamReject{
				Code: tunnelv1.StreamRejectCode_STREAM_REJECT_CODE_HOST_KEY_MISMATCH, Message: "mismatch"}}}, nil
		}
		return &tunnelv1.StreamOpenResult{Result: &tunnelv1.StreamOpenResult_Accept{Accept: &tunnelv1.StreamAccept{RayId: f.id}}}, nil
	})
	for _, o := range []*tunnelv1.StreamOpen{
		f.sshOpen(t, app, rejected, commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, ""),
		f.sshOpen(t, app, pinned, commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"),
		f.sshOpen(t, app, rdp, commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP, ""),
	} {
		conn, res, err := f.s.OpenStream(t.Context(), f.group, o)
		if err != nil {
			t.Fatal(err)
		}
		accepted := grantJTI(o.GetAccessGrant()) != rejected
		if (conn != nil) != accepted {
			t.Fatalf("stream %s: %v, accepted want %v", grantJTI(o.GetAccessGrant()), res, accepted)
		}
		if conn != nil {
			defer func() { _ = conn.Close() }()
		}
	}
	tun := f.s.tunnelsSnapshot()[0]
	tun.mu.Lock()
	n := 0
	if tun.firstUse.order != nil {
		n = tun.firstUse.order.Len()
	}
	tun.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d streams expect a report, want none", n)
	}
	for _, jti := range []string{rejected, pinned, rdp} {
		f.send(t, hostKeyReport(app, jti))
	}
	f.expectNothing(t)
}

// TestGrantJTI_FR_ACC_03 checks the unverified jti read used to match
// reports to streams (ADR-0050 decision 4).
func TestGrantJTI_FR_ACC_03(t *testing.T) {
	pki := agenttest.NewPKI(t)
	jti := newID(t)
	if got := grantJTI(pki.Grant(t, agenttest.GrantSpec{JTI: jti, App: newID(t), CG: newID(t)})); got != jti {
		t.Fatalf("jti %q, want %q", got, jti)
	}
	for _, tok := range []string{"", "v4.public", "v4.local.abc", "v4.public.!!", "v4.public.AAAA", "v3.public." + "A"} {
		if got := grantJTI(tok); got != "" {
			t.Fatalf("grantJTI(%q) = %q, want empty", tok, got)
		}
	}
}

// TestFirstUseExpiry_FR_ACC_03 checks that expected reports expire after
// hostKeyReportWindow, oldest first.
func TestFirstUseExpiry_FR_ACC_03(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	f := newFixture(t)
	f.s.o.Now = func() time.Time { return now }
	tun := &tunnel{s: f.s}
	pki := agenttest.NewPKI(t)
	payload, _ := proto.Marshal(&tunnelv1.RemoteConnectionParameters{Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH})
	open := func(jti string) *tunnelv1.StreamOpen {
		return &tunnelv1.StreamOpen{StreamType: tunnelv1.StreamType_STREAM_TYPE_REMOTE, ApplicationId: "app",
			AccessGrant: pki.Grant(t, agenttest.GrantSpec{JTI: jti, App: newID(t), CG: newID(t)}), RemoteParameters: &commonv1.SignedMessage{Payload: payload}}
	}
	a, b := newID(t), newID(t)
	tun.expectHostKeyReport(open(a))
	now = now.Add(time.Minute)
	tun.expectHostKeyReport(open(b))
	now = now.Add(hostKeyReportWindow - 30*time.Second) // a expired, b not
	tun.mu.Lock()
	tun.firstUse.expireLocked(now)
	_, hasA := tun.firstUse.index[remoteStreamKey{"app", a}]
	_, hasB := tun.firstUse.index[remoteStreamKey{"app", b}]
	n := tun.firstUse.order.Len()
	tun.mu.Unlock()
	if hasA || !hasB || n != 1 {
		t.Fatalf("after expiry: a %v, b %v, %d entries; want only b", hasA, hasB, n)
	}
}
