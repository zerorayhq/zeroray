package metrics

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// PoolStats is a snapshot of a database connection pool, the fields of
// pgxpool.Stat that the control plane exposes (#409). The package takes a
// snapshot function instead of the pool, so it stays free of the database
// driver.
type PoolStats struct {
	AcquireCount         int64         // successful acquires
	AcquireDuration      time.Duration // total time of successful acquires
	EmptyAcquireCount    int64         // successful acquires that waited for a connection
	EmptyAcquireWaitTime time.Duration // total time those acquires waited
	CanceledAcquireCount int64         // acquires that ended with their context
	AcquiredConns        int32
	IdleConns            int32
	ConstructingConns    int32
	TotalConns           int32
	MaxConns             int32
}

// PoolCollector exposes a database pool's statistics, read at scrape time.
// It exposes nothing until SetSource is called, so a control plane without a
// database has no pool series.
type PoolCollector struct {
	mu     sync.Mutex
	source func() PoolStats

	acquires, acquireSeconds, emptyAcquires, emptyWaitSeconds, canceled *prometheus.Desc
	acquired, idle, constructing, total, maxConns                       *prometheus.Desc
}

// SetSource sets the function that returns the pool's statistics, for
// example a wrapper of pgxpool.Pool.Stat.
func (c *PoolCollector) SetSource(f func() PoolStats) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.source = f
}

// Describe implements prometheus.Collector.
func (c *PoolCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range c.descs() {
		ch <- d
	}
}

func (c *PoolCollector) descs() []*prometheus.Desc {
	return []*prometheus.Desc{c.acquires, c.acquireSeconds, c.emptyAcquires, c.emptyWaitSeconds, c.canceled,
		c.acquired, c.idle, c.constructing, c.total, c.maxConns}
}

// Collect implements prometheus.Collector.
func (c *PoolCollector) Collect(ch chan<- prometheus.Metric) {
	c.mu.Lock()
	src := c.source
	c.mu.Unlock()
	if src == nil {
		return
	}
	s := src()
	counter := func(d *prometheus.Desc, v float64) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.CounterValue, v)
	}
	gauge := func(d *prometheus.Desc, v int32) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, float64(v))
	}
	counter(c.acquires, float64(s.AcquireCount))
	counter(c.acquireSeconds, s.AcquireDuration.Seconds())
	counter(c.emptyAcquires, float64(s.EmptyAcquireCount))
	counter(c.emptyWaitSeconds, s.EmptyAcquireWaitTime.Seconds())
	counter(c.canceled, float64(s.CanceledAcquireCount))
	gauge(c.acquired, s.AcquiredConns)
	gauge(c.idle, s.IdleConns)
	gauge(c.constructing, s.ConstructingConns)
	gauge(c.total, s.TotalConns)
	gauge(c.maxConns, s.MaxConns)
}

// poolCollector creates the collector, registers it and records its
// definitions.
func (b *builder) poolCollector() *PoolCollector {
	c := &PoolCollector{}
	desc := func(n string, t Type, help string) *prometheus.Desc {
		b.record(n, t, help, nil)
		return prometheus.NewDesc(n, help, nil, nil)
	}
	c.acquires = desc(b.counterName("db_pool_acquires", ""), Counter, "Successful connection acquires from the database pool.")
	c.acquireSeconds = desc(b.counterName("db_pool_acquire", "seconds"), Counter, "Total time of successful connection acquires.")
	c.emptyAcquires = desc(b.counterName("db_pool_empty_acquires", ""), Counter, "Successful acquires that waited because no connection was idle.")
	c.emptyWaitSeconds = desc(b.counterName("db_pool_empty_acquire_wait", "seconds"), Counter, "Total time acquires waited because no connection was idle.")
	c.canceled = desc(b.counterName("db_pool_canceled_acquires", ""), Counter, "Acquires that ended with their context before getting a connection.")
	c.acquired = desc(b.name("db_pool_acquired_connections", ""), Gauge, "Connections in use.")
	c.idle = desc(b.name("db_pool_idle_connections", ""), Gauge, "Idle connections.")
	c.constructing = desc(b.name("db_pool_constructing_connections", ""), Gauge, "Connections being opened.")
	c.total = desc(b.name("db_pool_connections", ""), Gauge, "Open connections: acquired, idle and constructing.")
	c.maxConns = desc(b.name("db_pool_max_connections", ""), Gauge, "Largest number of connections the pool opens.")
	b.reg.MustRegister(c)
	return c
}
