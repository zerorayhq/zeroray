package tunnelserver

import (
	"container/list"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
)

// hostKeyReportWindow is how long after StreamOpen a first-use SSH stream's
// SshHostKeyReport is accepted. The ray sends it right after the
// accept on the control stream, which may arrive after a short stream ended.
const hostKeyReportWindow = 2 * time.Minute

// dropLogInterval rate-limits the log line for dropped reports, whose
// content the ray controls.
const dropLogInterval = 10 * time.Second

// remoteStreamKey names a first-use SSH stream for the report check.
type remoteStreamKey struct{ app, jti string }

// firstUse is one first-use SSH stream awaiting its report.
type firstUse struct {
	key remoteStreamKey
	at  time.Time
}

// firstUseStreams tracks first-use SSH streams of one tunnel in StreamOpen
// order: a FIFO for expiry and an index for the report lookup. The tunnel's
// mu guards it.
type firstUseStreams struct {
	order *list.List // of *firstUse, oldest first
	index map[remoteStreamKey][]*list.Element
	// Dropped reports since the last log line.
	dropped   int
	droppedAt time.Time
}

// grantJTI reads the jti claim of a PASETO v4.public token without
// verifying it. The data plane only uses it to match a ray's
// SshHostKeyReport to a stream it opened itself; the control plane verifies
// the grant and the report's signature (ADR-0050 decisions 4 and 5).
func grantJTI(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) < 3 || parts[0] != "v4" || parts[1] != "public" {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(raw) <= 64 {
		return ""
	}
	var claims struct {
		JTI string `json:"jti"`
	}
	if json.Unmarshal(raw[:len(raw)-64], &claims) != nil {
		return ""
	}
	return claims.JTI
}

// firstUseKey returns the key of a first-use SSH stream: a remote stream
// whose remote parameters name SSH and carry no pinned host key. The
// parameters are read without verifying their signature; the ray
// verifies them and the control plane verifies the report.
func firstUseKey(open *tunnelv1.StreamOpen) (remoteStreamKey, bool) {
	if open.GetStreamType() != tunnelv1.StreamType_STREAM_TYPE_REMOTE {
		return remoteStreamKey{}, false
	}
	var rp tunnelv1.RemoteConnectionParameters
	if proto.Unmarshal(open.GetRemoteParameters().GetPayload(), &rp) != nil ||
		rp.GetProtocol() != commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH || rp.GetSshHostKey() != "" {
		return remoteStreamKey{}, false
	}
	k := remoteStreamKey{open.GetApplicationId(), grantJTI(open.GetAccessGrant())}
	return k, k.app != "" && k.jti != ""
}

// expectHostKeyReport records a first-use SSH stream before its StreamOpen
// is written, so a report that overtakes the accept is not lost (ADR-0050
// decision 4). The returned function forgets the stream again; openStream
// calls it when the stream is not accepted.
func (t *tunnel) expectHostKeyReport(open *tunnelv1.StreamOpen) (forget func()) {
	k, ok := firstUseKey(open)
	if !ok {
		return func() {}
	}
	now := t.s.o.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	f := &t.firstUse
	if f.order == nil {
		f.order, f.index = list.New(), map[remoteStreamKey][]*list.Element{}
	}
	f.expireLocked(now)
	e := f.order.PushBack(&firstUse{key: k, at: now})
	f.index[k] = append(f.index[k], e)
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		f.removeLocked(e)
	}
}

// expireLocked drops entries older than hostKeyReportWindow from the front.
func (f *firstUseStreams) expireLocked(now time.Time) {
	for e := f.order.Front(); e != nil && now.Sub(e.Value.(*firstUse).at) > hostKeyReportWindow; e = f.order.Front() {
		f.removeLocked(e)
	}
}

func (f *firstUseStreams) removeLocked(e *list.Element) {
	fu, ok := e.Value.(*firstUse)
	if !ok || f.index == nil {
		return
	}
	els := f.index[fu.key]
	for i, x := range els {
		if x == e {
			els = append(els[:i], els[i+1:]...)
			break
		}
	}
	if len(els) == 0 {
		delete(f.index, fu.key)
	} else {
		f.index[fu.key] = els
	}
	f.order.Remove(e)
	e.Value = nil
}

// relayHostKeyReport relays a ray's SshHostKeyReport unchanged to the
// control plane, attributed to this tunnel's ray, only for a
// first-use SSH stream this data plane opened on this tunnel for the same
// application and grant; each stream relays at most one report (ADR-0050
// decision 4). Other reports are dropped with a rate-limited log line; the
// tunnel stays open.
func (t *tunnel) relayHostKeyReport(r *tunnelv1.SshHostKeyReport) {
	k := remoteStreamKey{r.GetApplicationId(), r.GetGrantJti()}
	now := t.s.o.Now()
	t.mu.Lock()
	f := &t.firstUse
	ok := false
	if f.order != nil {
		f.expireLocked(now)
		if els := f.index[k]; len(els) > 0 {
			f.removeLocked(els[0])
			ok = true
		}
	}
	var logDropped int
	if !ok {
		f.dropped++
		if now.Sub(f.droppedAt) >= dropLogInterval {
			logDropped, f.dropped, f.droppedAt = f.dropped, 0, now
		}
	}
	t.mu.Unlock()
	if !ok {
		if logDropped > 0 {
			t.s.log.Warn("ssh host key reports dropped: no matching first-use ssh stream on this tunnel",
				"ray_id", t.rayID, "tunnel_id", t.id, "dropped", logDropped)
		}
		return
	}
	t.s.relayEvent(&edgev1.TelemetryEvent{RelayedFromRayId: t.rayID, Event: &edgev1.TelemetryEvent_SshHostKeyReport{
		SshHostKeyReport: &edgev1.SshHostKeyReport{
			ApplicationId:     r.GetApplicationId(),
			GrantJti:          r.GetGrantJti(),
			HostKey:           r.GetHostKey(),
			ObservedAt:        r.GetObservedAt(),
			CertificateSerial: r.GetCertificateSerial(),
			Signature:         r.GetSignature(),
			ConfigRevision:    r.GetConfigRevision(),
		},
	}})
}
