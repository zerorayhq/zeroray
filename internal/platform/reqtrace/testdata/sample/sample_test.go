package sample

import "testing"

func TestGrant_FR_CON_04(t *testing.T) {}

// TestPolicy covers FR-POL-01 and NFR-SEC-03.
func TestPolicy(t *testing.T) {}

func TestChain(t *testing.T) {
	t.Run("detects a modified entry (FR-AUD-02)", func(t *testing.T) {})
}

// helper mentions FR-IDN-01 but is not a test.
func helper() {}

// TestIgnored mentions FR-ACC-01 only as data.
//
//reqtrace:ignore
func TestIgnored(t *testing.T) {}
