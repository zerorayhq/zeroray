// Package health serves the liveness (/healthz) and readiness (/readyz)
// endpoints of every binary (specification section 5.11, api/spec/observability.md).
//
// Liveness answers 200 as long as the process can serve HTTP; it runs no
// checks, so a failing dependency never makes Kubernetes restart a healthy
// process. Readiness runs every registered check with a timeout and answers
// 200 only when all pass, otherwise 503. Both return a small JSON body.
package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"sync"
	"time"
)

// Paths of the endpoints.
const (
	PathLive  = "/healthz"
	PathReady = "/readyz"
)

// CheckFunc reports nil when the dependency it checks is usable.
type CheckFunc func(ctx context.Context) error

// Checker holds the registered readiness checks.
type Checker struct {
	mu      sync.RWMutex
	checks  map[string]CheckFunc
	timeout time.Duration
	// draining makes readiness fail during graceful shutdown.
	draining bool
}

// New returns a Checker whose checks each get timeout (default 2s).
func New(timeout time.Duration) *Checker {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &Checker{checks: map[string]CheckFunc{}, timeout: timeout}
}

// Register adds or replaces a named readiness check.
func (c *Checker) Register(name string, fn CheckFunc) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checks[name] = fn
}

// SetDraining marks the process as shutting down: readiness fails from now on
// so load balancers stop sending new requests.
func (c *Checker) SetDraining() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.draining = true
}

// Result is the JSON body of both endpoints.
type Result struct {
	Status string            `json:"status"`
	Checks map[string]string `json:"checks,omitempty"`
}

var errDraining = errors.New("shutting down")

// Check runs all checks and returns per-check errors (nil entries passed).
func (c *Checker) Check(ctx context.Context) map[string]error {
	c.mu.RLock()
	names := make([]string, 0, len(c.checks))
	for n := range c.checks {
		names = append(names, n)
	}
	sort.Strings(names)
	fns := make([]CheckFunc, len(names))
	for i, n := range names {
		fns[i] = c.checks[n]
	}
	draining := c.draining
	c.mu.RUnlock()

	out := make(map[string]error, len(names)+1)
	if draining {
		out["shutdown"] = errDraining
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i, fn := range fns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, c.timeout)
			defer cancel()
			err := fn(cctx)
			mu.Lock()
			out[names[i]] = err
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// LiveHandler serves /healthz.
func (c *Checker) LiveHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, Result{Status: "ok"})
	})
}

// ReadyHandler serves /readyz.
func (c *Checker) ReadyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res := Result{Status: "ok", Checks: map[string]string{}}
		code := http.StatusOK
		for name, err := range c.Check(r.Context()) {
			if err != nil {
				res.Checks[name] = err.Error()
				res.Status = "unavailable"
				code = http.StatusServiceUnavailable
			} else {
				res.Checks[name] = "ok"
			}
		}
		writeJSON(w, code, res)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// cachedCheckTimeout bounds one run of a cached check. It runs detached from
// the caller's context, so a probe that gives up early cannot cache its own
// cancellation as the dependency's result.
const cachedCheckTimeout = 5 * time.Second

// now is the clock of Cached; tests replace it so cache windows do not depend
// on how fast a loaded machine runs.
var now = time.Now

// Cached wraps a check so the dependency is queried at most once per ttl;
// calls in between return the last result. Expensive or rate-limited checks,
// such as an operation on the PKCS#11 token, use it so that frequent probes
// and metric scrapes do not hit the dependency each time (ADR-0008).
func Cached(fn CheckFunc, ttl time.Duration) CheckFunc {
	var (
		mu      sync.Mutex
		checked time.Time
		last    error
	)
	return func(ctx context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		if !checked.IsZero() && now().Sub(checked) < ttl {
			return last
		}
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cachedCheckTimeout)
		defer cancel()
		last = fn(cctx)
		checked = now()
		return last
	}
}
