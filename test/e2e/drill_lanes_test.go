package e2e

import (
	"testing"
	"time"
)

// TestAnalyzeLanes checks the arithmetic of the replica loss drill
// (NFR-HA-01) without an installation.
func TestAnalyzeLanes(t *testing.T) {
	killed := time.Unix(1000, 0)
	at := func(d time.Duration) time.Time { return killed.Add(d) }
	results := [][]laneResult{
		// Surviving replica: kept-alive connection, no error.
		{{at(-time.Second), true, true}, {at(time.Second), true, true}, {at(failoverWindow + time.Second), true, true}},
		// Killed replica: one error, then a new connection that works.
		{{at(-time.Second), true, true}, {at(time.Second), false, true}, {at(2 * time.Second), true, false},
			{at(failoverWindow + time.Second), true, true}},
		// Reconnected without an error still counts as broken; a failure
		// after the window counts as late.
		{{at(time.Second), true, false}, {at(failoverWindow + 2*time.Second), false, true}},
	}
	survivors, broken, late, lateFailed := analyzeLanes(results, killed)
	if survivors != 1 || broken != 2 || late != 3 || lateFailed != 1 {
		t.Fatalf("survivors %d broken %d late %d lateFailed %d, want 1 2 3 1", survivors, broken, late, lateFailed)
	}
}
