//go:build race

package siem

// raceEnabled relaxes timing assertions under the race detector.
const raceEnabled = true
