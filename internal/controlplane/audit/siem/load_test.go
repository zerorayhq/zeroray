package siem

import (
	"os"
	"testing"
	"time"
)

// TestSustainedLoad_FR_AUD_04 is the WS9 acceptance run "1,000 events per
// second sustained for 10 minutes without backlog growth". It is opt-in
// because of its length: set ZERORAY_SIEM_LOAD_DURATION (for example
// 10m). Events are appended through the audit store at 1,000 per second
// in batches of 100 and exported over TLS; the backlog is sampled every
// 10 seconds and must stay bounded, and every event must arrive in order.
func TestSustainedLoad_FR_AUD_04(t *testing.T) {
	dur, err := time.ParseDuration(os.Getenv("ZERORAY_SIEM_LOAD_DURATION"))
	if err != nil || dur <= 0 {
		t.Skip("set ZERORAY_SIEM_LOAD_DURATION to run the sustained load test")
	}
	c := startCluster(t)
	e := c.newEnv(t, nil)
	r := newReceiver(t)
	dest := e.create(t, tlsDest("load", r, "cef"))
	e.run(t)

	const rate, batch = 1000, 100
	tick := time.NewTicker(time.Second * batch / rate)
	defer tick.Stop()
	sample := time.NewTicker(10 * time.Second)
	defer sample.Stop()
	end := time.Now().Add(dur)
	var want []string
	var samples []float64
	behind := 0
	for time.Now().Before(end) {
		select {
		case <-tick.C:
			want = append(want, e.appendAccess(t, batch)...)
		case <-sample.C:
			b := e.backlogOf(dest.Id.String())
			samples = append(samples, b)
			t.Logf("%s: %d appended, backlog %.0f", time.Now().Format(time.TimeOnly), len(want), b)
		}
		if len(tick.C) > 0 {
			behind++
		}
	}
	elapsed := dur
	waitFor(t, time.Minute, "drain", func() bool { return len(ids(r.messages())) >= len(want) })
	got := ids(r.messages())
	if len(got) != len(want) {
		t.Fatalf("%d of %d events arrived", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order differs at %d", i)
		}
	}
	if eps := float64(len(want)) / elapsed.Seconds(); eps < 0.95*rate {
		t.Errorf("appended %.0f events/s, below the target (load generator fell behind %d times)", eps, behind)
	}
	// Backlog growth: the last third of the samples must not exceed the
	// first third by more than one poll interval of events.
	if n := len(samples); n >= 6 {
		var first, last float64
		for _, v := range samples[:n/3] {
			first = max(first, v)
		}
		for _, v := range samples[n-n/3:] {
			last = max(last, v)
		}
		if last > first+2*batch && last > 1000 {
			t.Errorf("backlog grew from %.0f to %.0f", first, last)
		}
	}
}
