package main

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/rbac"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/controlplane/observability"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
)

// plugObservability builds WS10's service and plugs it in as the component
// registry (data plane state and tunnel reports), the Dashboard and Issues
// areas of the Admin API, the singleton issue detection job and the
// per-replica publisher (FR-MON-01 to FR-MON-03, FR-ADM-04, ADR-0030).
//
// The dashboard's recent denials come from denials (WS9's audit store)
// and zeroray_controlplane_sessions_active from p.Sessions (WS2's session
// store), when WS2 is plugged. The dashboard's active remote sessions come
// from remote, which counts the IF-7 channels from their audit events
// (ADR-0067); nil leaves the count at 0.
func plugObservability(p *Plugged, d pluginDeps, certs observability.CertificateLister, denials observability.DenialSource, remote observability.RemoteSessionCounter) (*observability.Service, error) {
	svc, err := observability.New(observability.Options{
		Pool: d.pool, Replica: d.replica, Version: version,
		Metrics: d.cpMetrics, Gatherer: d.gatherer,
		Rays: d.readers, Certificates: certs, Denials: denials, Remote: remote, Sessions: p.Sessions,
		Revisions: observability.RevisionFunc(func(ctx context.Context) (uint64, error) {
			return store.CurrentRevision(ctx, d.pool)
		}),
		Logger: d.logger.With("subsystem", "observability"),
	})
	if err != nil {
		return nil, err
	}
	p.StateSink = svc
	p.Hosted.DashboardHandlers = svc
	p.Hosted.IssuesHandlers = svc
	p.Jobs = append(p.Jobs, svc.Job())
	p.Background = append(p.Background, svc.Publish)
	return svc, nil
}

// otherRoute is the route label of API requests that match no operation,
// so raw paths never become label values (api/spec/observability.md 3.2).
const otherRoute = "unmatched"

// instrumentHTTP counts and times the Admin API and webhook API requests
// of the management listener by route template (observability.md 3.4).
// Admin UI requests are not counted.
func instrumentHTTP(m *metrics.ControlPlane, next http.Handler) http.Handler {
	if m == nil {
		return next
	}
	matrix := rbac.MustLoad()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		route, method := otherRoute, methodLabel(r.Method)
		switch {
		case r.URL.Path == verdictPath:
			route = verdictPath
		case strings.HasPrefix(r.URL.Path, rbac.BasePath+"/"):
			if op, _ := matrix.Match(r.Method, strings.TrimPrefix(r.URL.Path, rbac.BasePath)); op != nil {
				route = rbac.BasePath + op.Path
			}
		}
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		start := time.Now()
		next.ServeHTTP(rec, r)
		m.HTTPRequestDuration.WithLabelValues(method, route).Observe(time.Since(start).Seconds())
		m.HTTPRequests.WithLabelValues(method, route, strconv.Itoa(rec.code)).Inc()
	})
}

// otherMethod is the method label of requests with a method outside the
// standard set, so a client cannot create series at will
// (observability.md 3.2).
const otherMethod = "other"

// methodLabel returns the method itself for the standard HTTP methods and
// otherMethod for anything else.
func methodLabel(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return m
	}
	return otherMethod
}

type statusRecorder struct {
	http.ResponseWriter
	code    int
	written bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.written {
		s.code, s.written = code, true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	s.written = true
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// grpcMetricOptions count every Edge API call and time unary calls
// (observability.md 3.4).
func grpcMetricOptions(m *metrics.ControlPlane) []grpc.ServerOption {
	if m == nil {
		return nil
	}
	split := func(full string) (string, string) {
		full = strings.TrimPrefix(full, "/")
		if i := strings.LastIndexByte(full, '/'); i >= 0 {
			return full[:i], full[i+1:]
		}
		return full, ""
	}
	return []grpc.ServerOption{
		grpc.ChainUnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
			svc, method := split(info.FullMethod)
			start := time.Now()
			resp, err := h(ctx, req)
			m.GRPCRequestDuration.WithLabelValues(svc, method).Observe(time.Since(start).Seconds())
			m.GRPCRequests.WithLabelValues(svc, method, status.Code(err).String()).Inc()
			return resp, err
		}),
		grpc.ChainStreamInterceptor(func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			svc, method := split(info.FullMethod)
			err := h(srv, ss)
			m.GRPCRequests.WithLabelValues(svc, method, status.Code(err).String()).Inc()
			return err
		}),
	}
}

// edgeLinkGaugeInterval is how often the edge link gauge is refreshed.
const edgeLinkGaugeInterval = 5 * time.Second

// trackEdgeLinks keeps zeroray_controlplane_edge_links at the number of
// established links until ctx ends.
func trackEdgeLinks(ctx context.Context, m *metrics.ControlPlane, up func() []string) {
	t := time.NewTicker(edgeLinkGaugeInterval)
	defer t.Stop()
	for {
		m.EdgeLinks.Set(float64(len(up())))
		select {
		case <-ctx.Done():
			m.EdgeLinks.Set(0)
			return
		case <-t.C:
		}
	}
}

// skipRegisterer registers every collector on reg except those whose
// descriptors name one of skip. A workstream that registers one of WS10's
// metrics itself, under the same name, labels and meaning, keeps it; a
// second registration would fail at startup. WS10's issue detection reads
// such metrics from the registry by name (ADR-0030).
type skipRegisterer struct {
	reg  prometheus.Registerer
	skip map[string]bool
}

func (s skipRegisterer) skipped(c prometheus.Collector) bool {
	ch := make(chan *prometheus.Desc, 4)
	go func() { c.Describe(ch); close(ch) }()
	skip := false
	for d := range ch {
		if s.skip[descName(d)] {
			skip = true
		}
	}
	return skip
}

func (s skipRegisterer) Register(c prometheus.Collector) error {
	if s.skipped(c) {
		return nil
	}
	return s.reg.Register(c)
}

func (s skipRegisterer) MustRegister(cs ...prometheus.Collector) {
	for _, c := range cs {
		if err := s.Register(c); err != nil {
			panic(err)
		}
	}
}

func (s skipRegisterer) Unregister(c prometheus.Collector) bool { return s.reg.Unregister(c) }

// descName extracts fqName from a descriptor's String form,
// `Desc{fqName: "name", ...}`.
func descName(d *prometheus.Desc) string {
	s := d.String()
	const key = `fqName: "`
	i := strings.Index(s, key)
	if i < 0 {
		return ""
	}
	s = s[i+len(key):]
	if j := strings.IndexByte(s, '"'); j >= 0 {
		return s[:j]
	}
	return ""
}

// ownMetrics are the names of WS10's set that another workstream registers
// itself; none at present. WS9's audit store takes WS10's counter
// (audit.Options.AuditEvents).
var ownMetrics []string

// newControlPlaneMetrics registers WS10's metric set without the names in
// ownMetrics.
func newControlPlaneMetrics(reg prometheus.Registerer) *metrics.ControlPlane {
	skip := map[string]bool{}
	for _, n := range ownMetrics {
		skip[n] = true
	}
	return metrics.NewControlPlane(skipRegisterer{reg: reg, skip: skip})
}

// poolStats copies the statistics of the control plane's database pool
// into WS10's pool collector (#409).
func poolStats(st *pgxpool.Stat) metrics.PoolStats {
	return metrics.PoolStats{
		AcquireCount:         st.AcquireCount(),
		AcquireDuration:      st.AcquireDuration(),
		EmptyAcquireCount:    st.EmptyAcquireCount(),
		EmptyAcquireWaitTime: st.EmptyAcquireWaitTime(),
		CanceledAcquireCount: st.CanceledAcquireCount(),
		AcquiredConns:        st.AcquiredConns(),
		IdleConns:            st.IdleConns(),
		ConstructingConns:    st.ConstructingConns(),
		TotalConns:           st.TotalConns(),
		MaxConns:             st.MaxConns(),
	}
}
