//go:build race

package edge_test

// raceEnabled is true in race detector builds, which copy bytes about an
// order of magnitude slower.
const raceEnabled = true
