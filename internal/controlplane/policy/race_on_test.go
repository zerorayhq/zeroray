//go:build race

package policy

// raceEnabled reports a build with the race detector, which slows code
// several times, so latency limits are only logged (NFR-PERF-03).
const raceEnabled = true
