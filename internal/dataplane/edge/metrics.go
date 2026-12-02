package edge

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
)

// Metrics returns the data plane metric set of api/spec/observability.md
// section 3.4, or nil when the edge was built without a registerer. The
// caller keeps the gauges the edge cannot see (edge_connected, tunnels,
// certificate_expiry_timestamp_seconds) current.
func (e *Edge) Metrics() *metrics.DataPlane { return e.dm }

// remoteMetrics hands the WS6 channel the remote collectors of the data
// plane set, so they are registered once.
func remoteMetrics(dm *metrics.DataPlane) *remote.Metrics {
	if dm == nil {
		return nil
	}
	return &remote.Metrics{
		Sessions: dm.RemoteSessions,
		Closes:   dm.RemoteCloses,
		Dropped:  dm.RemoteDropped,
		Renewals: dm.GrantRenewals,
		Chunks:   dm.RecordingChunks,
	}
}

type arrivalKey struct{}

// observe serves a portal or application request and counts it in
// zeroray_dataplane_http_requests_total by the status sent to the
// browser. The arrival time goes into the request context for the added
// latency histogram.
// It also logs every 4xx answer the edge itself gives (not those of the
// published applications) with its reason and request ID (#146).
func (e *Edge) observe(w http.ResponseWriter, r *http.Request, serve func(http.ResponseWriter, *http.Request)) {
	note := &answerNote{}
	ctx := context.WithValue(r.Context(), answerNoteKey{}, note)
	if e.dm != nil {
		ctx = context.WithValue(ctx, arrivalKey{}, time.Now())
	}
	r = r.WithContext(ctx)
	rec := &statusRecorder{ResponseWriter: w}
	serve(rec, r)
	code := rec.code
	if code == 0 {
		code = http.StatusOK
	}
	if e.dm != nil {
		e.dm.HTTPRequests.WithLabelValues("http", strconv.Itoa(code)).Inc()
	}
	if code >= 400 && code < 500 && note.edge {
		e.logClientError(r, code, note)
	}
}

// answerNote records why the edge answered as it did; writeProblem and
// the edge's pages fill it for observe's log line. edge is false for an
// answer proxied from the application.
type answerNote struct {
	edge                bool
	code, detail, cause string
}

type answerNoteKey struct{}

// noteAnswer records the reason of a non-problem answer (a rendered page).
func noteAnswer(r *http.Request, code, detail string) {
	if n, ok := r.Context().Value(answerNoteKey{}).(*answerNote); ok {
		n.edge, n.code, n.detail = true, code, detail
	}
}

// logClientError logs a 4xx answer with its reason and the request ID, so
// an operator can tell why a browser got it. A missing session (401) is
// routine and logged at Debug.
func (e *Edge) logClientError(r *http.Request, status int, n *answerNote) {
	level := slog.LevelInfo
	if status == http.StatusUnauthorized {
		level = slog.LevelDebug
	}
	attrs := []any{"status", status, "method", r.Method, "host", r.Host, "path", r.URL.Path,
		"request_id", logging.RequestID(r.Context())}
	if n.code != "" {
		attrs = append(attrs, "code", n.code)
	}
	if n.detail != "" {
		attrs = append(attrs, "detail", n.detail)
	}
	if n.cause != "" {
		attrs = append(attrs, "cause", n.cause)
	}
	e.logger.Log(r.Context(), level, "client error answered", attrs...)
}

// statusRecorder remembers the status of a response. Unwrap lets
// http.ResponseController (flushing, hijacking for WebSocket upgrades)
// reach the underlying writer.
type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.code == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		s.code = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.code == 0 {
		s.code = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := s.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("edge: response writer cannot be hijacked")
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// latencyTransport observes the added proxy latency (NFR-PERF-02): the
// time from the request's arrival at the edge until it is handed to the
// tunnel transport, which excludes the upstream time.
type latencyTransport struct {
	http.RoundTripper
	h interface{ Observe(float64) }
}

func (t latencyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if start, ok := req.Context().Value(arrivalKey{}).(time.Time); ok {
		t.h.Observe(time.Since(start).Seconds())
	}
	return t.RoundTripper.RoundTrip(req)
}

func (e *Edge) withLatency(rt http.RoundTripper) http.RoundTripper {
	if e.dm == nil {
		return rt
	}
	return latencyTransport{RoundTripper: rt, h: e.dm.HTTPRequestDuration}
}

// meteredTunnels counts the tunnel streams the edge opens for browsers
// (streams_open by stream type) and the StreamReject answers
// (stream_rejects_total by rejection code).
type meteredTunnels struct {
	TunnelServer
	m *metrics.DataPlane
}

func (t *meteredTunnels) OpenStream(ctx context.Context, group string, open *tunnelv1.StreamOpen) (net.Conn, *tunnelv1.StreamOpenResult, error) {
	conn, res, err := t.TunnelServer.OpenStream(ctx, group, open)
	if rej := res.GetReject(); rej != nil {
		t.m.StreamRejects.WithLabelValues(rejectReason(rej.GetCode())).Inc()
	}
	if err != nil || conn == nil || res.GetAccept() == nil {
		return conn, res, err
	}
	g := t.m.StreamsOpen.WithLabelValues(streamTypeLabel(open.GetStreamType()))
	g.Inc()
	return &meteredConn{Conn: conn, done: g.Dec}, res, nil
}

func streamTypeLabel(t tunnelv1.StreamType) string {
	if t == tunnelv1.StreamType_STREAM_TYPE_REMOTE {
		return "remote"
	}
	return "tcp"
}

// rejectReason is the rejection code as a bounded label value, for
// example target_unreachable. A code outside the contract's enum (from a
// newer or misbehaving ray) is "other", so a ray cannot create
// a series per integer (observability.md section 3.2).
func rejectReason(c tunnelv1.StreamRejectCode) string {
	name, ok := tunnelv1.StreamRejectCode_name[int32(c)]
	if !ok {
		return "other"
	}
	return strings.ToLower(strings.TrimPrefix(name, "STREAM_REJECT_CODE_"))
}

type meteredConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *meteredConn) Close() error {
	c.once.Do(c.done)
	return c.Conn.Close()
}

// CloseWrite half-closes the stream when the underlying one can.
func (c *meteredConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("edge: stream cannot be half-closed")
}
