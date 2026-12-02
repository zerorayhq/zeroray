// Package telemetry provides the per-process Prometheus metrics registry and
// its HTTP handler (specification section 5.11). It lives here rather than in
// internal/platform/metrics/, which WS10 owns for the metric definitions and
// conventions (ADR-0006).
//
// Metric names follow api/spec/observability.md:
// zeroray_<component>_<name>_<unit>. Use Name to build them.
package telemetry

import (
	"fmt"
	"net/http"
	"regexp"
	"runtime"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Namespace prefixes every ZeroRay metric.
const Namespace = "zeroray"

var namePart = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// Name returns zeroray_<component>_<name>_<unit>, or without the unit
// suffix when unit is empty (for example for *_info gauges). It panics on an
// invalid part, since metric names are compile-time constants.
func Name(component, name, unit string) string {
	for _, p := range []string{component, name} {
		if !namePart.MatchString(p) {
			panic(fmt.Sprintf("telemetry: invalid metric name part %q", p))
		}
	}
	n := Namespace + "_" + component + "_" + name
	if unit != "" {
		if !namePart.MatchString(unit) {
			panic(fmt.Sprintf("telemetry: invalid metric unit %q", unit))
		}
		n += "_" + unit
	}
	return n
}

// Registry is a component's metrics registry. It embeds a
// *prometheus.Registry, so callers register their collectors on it directly.
type Registry struct {
	*prometheus.Registry
	component string
}

// BuildInfo describes the running binary.
type BuildInfo struct {
	Version  string
	Revision string
}

// NewRegistry returns a registry with the Go runtime and process collectors
// and the gauge zeroray_<component>_build_info{version,revision,goversion}
// set to 1. It never uses the global default registry.
func NewRegistry(component string, info BuildInfo) *Registry {
	r := &Registry{Registry: prometheus.NewRegistry(), component: component}
	r.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	bi := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: Name(component, "build_info", ""),
		Help: "Build information of the running binary; the value is always 1.",
		ConstLabels: prometheus.Labels{
			"version":   info.Version,
			"revision":  info.Revision,
			"goversion": runtime.Version(),
		},
	})
	bi.Set(1)
	r.MustRegister(bi)
	return r
}

// Component returns the component name used in metric names.
func (r *Registry) Component() string { return r.component }

// Name returns a metric name for this registry's component.
func (r *Registry) Name(name, unit string) string { return Name(r.component, name, unit) }

// Handler serves the registry in the Prometheus text exposition format.
// HandlerOpts.Registry stays unset: it would register the handler's own
// promhttp_metric_handler_errors_total, which is not an zeroray_ metric
// and fails the exposition check of api/spec/observability.md section 3.1.
// A gathering error is answered with HTTP 500 and not logged; use
// HandlerWithErrorLog to log it.
func (r *Registry) Handler() http.Handler {
	return r.HandlerWithErrorLog(nil)
}

// HandlerWithErrorLog is Handler that also writes gathering errors to
// errorLog (nil logs nothing). With HandlerOpts.Registry unset this log is
// the only record of such errors in the process.
func (r *Registry) HandlerWithErrorLog(errorLog promhttp.Logger) http.Handler {
	opts := promhttp.HandlerOpts{EnableOpenMetrics: false}
	if errorLog != nil {
		opts.ErrorLog = errorLog
	}
	return promhttp.HandlerFor(r.Registry, opts)
}
