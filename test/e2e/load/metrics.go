package load

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// histogram is the cumulative bucket counts of one histogram metric summed
// over every series and every scraped replica, keyed by upper bound.
type histogram map[float64]uint64

// families maps a metric name to its summed histogram.
type families map[string]histogram

type scrape struct{ dp, cp families }

func scrapeAll(ctx context.Context, cfg Config) (scrape, error) {
	var s scrape
	var err error
	if s.dp, err = scrapeURLs(ctx, cfg.MetricsClient, cfg.DataPlaneMetrics); err != nil {
		return s, err
	}
	s.cp, err = scrapeURLs(ctx, cfg.MetricsClient, cfg.ControlPlaneMetrics)
	return s, err
}

func scrapeURLs(ctx context.Context, c *http.Client, urls []string) (families, error) {
	out := families{}
	for _, u := range urls {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			cancel()
			return nil, err
		}
		resp, err := c.Do(req)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("scrape %s: %w", u, err)
		}
		err = parseInto(out, resp.Body)
		_ = resp.Body.Close()
		cancel()
		if err != nil {
			return nil, fmt.Errorf("scrape %s: %w", u, err)
		}
	}
	return out, nil
}

// parseInto adds the histograms of a Prometheus text exposition to out.
func parseInto(out families, r io.Reader) error {
	p := expfmt.NewTextParser(model.UTF8Validation)
	mfs, err := p.TextToMetricFamilies(r)
	if err != nil {
		return err
	}
	for name, mf := range mfs {
		if mf.GetType() != dto.MetricType_HISTOGRAM {
			continue
		}
		h := out[name]
		if h == nil {
			h = histogram{}
			out[name] = h
		}
		for _, m := range mf.GetMetric() {
			addHistogram(h, m)
			// A histogram with a phase label is also kept per phase
			// (zeroray_controlplane_policy_decision_phase_duration_seconds,
			// ADR-0090 decision 3).
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "phase" {
					key := phaseKey(name, lp.GetValue())
					if out[key] == nil {
						out[key] = histogram{}
					}
					addHistogram(out[key], m)
				}
			}
		}
	}
	return nil
}

func addHistogram(h histogram, m *dto.Metric) {
	hasInf := false
	for _, b := range m.GetHistogram().GetBucket() {
		h[b.GetUpperBound()] += b.GetCumulativeCount()
		hasInf = hasInf || math.IsInf(b.GetUpperBound(), 1)
	}
	if !hasInf {
		h[math.Inf(1)] += m.GetHistogram().GetSampleCount()
	}
}

// phaseKey names the histogram of one phase of a phase-labelled metric in
// families.
func phaseKey(name, phase string) string { return name + `{phase="` + phase + `"}` }

// count is the number of observations of a cumulative histogram.
func (h histogram) count() uint64 { return h[math.Inf(1)] }

// delta returns the bucket counts of name observed between before and f. A
// counter reset (a restarted replica) gives a negative difference, which is
// clamped to zero.
func (f families) delta(before families, name string) histogram {
	out := histogram{}
	for ub, n := range f[name] {
		if b := before[name][ub]; n > b {
			out[ub] = n - b
		} else {
			out[ub] = 0
		}
	}
	return out
}

// quantile estimates the q quantile from cumulative buckets the way
// Prometheus' histogram_quantile does: linear interpolation inside the
// bucket. It returns -1 for an empty histogram, and the highest finite bound
// when the quantile falls into the +Inf bucket.
func quantile(h histogram, q float64) time.Duration {
	d, _ := quantileBucket(h, q)
	return d
}

// quantileBucket is quantile with the bounds of the bucket the quantile
// falls into, so that a report shows how much the interpolation decides.
// For the +Inf bucket both bounds are the highest finite one.
func quantileBucket(h histogram, q float64) (time.Duration, [2]time.Duration) {
	bounds := make([]float64, 0, len(h))
	for ub := range h {
		bounds = append(bounds, ub)
	}
	sort.Float64s(bounds)
	if len(bounds) == 0 {
		return -1, [2]time.Duration{}
	}
	total := h[bounds[len(bounds)-1]]
	if total == 0 {
		return -1, [2]time.Duration{}
	}
	rank := q * float64(total)
	prevBound, prevCount := 0.0, uint64(0)
	for _, ub := range bounds {
		c := h[ub]
		if float64(c) >= rank {
			if math.IsInf(ub, 1) {
				return seconds(prevBound), [2]time.Duration{seconds(prevBound), seconds(prevBound)}
			}
			bucket := [2]time.Duration{seconds(prevBound), seconds(ub)}
			if c == prevCount {
				return seconds(ub), bucket
			}
			return seconds(prevBound + (ub-prevBound)*(rank-float64(prevCount))/float64(c-prevCount)), bucket
		}
		prevBound, prevCount = ub, c
	}
	return seconds(prevBound), [2]time.Duration{seconds(prevBound), seconds(prevBound)}
}

func seconds(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }
