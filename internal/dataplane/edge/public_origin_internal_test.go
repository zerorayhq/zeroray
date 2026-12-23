package edge

import (
	"net/http/httptest"
	"testing"
)

// TestPublicOriginPort_FR_ACC_02 covers FR-ACC-02 (ADR-0087): the public
// origin keeps only a numeric port from 1 to 65535 of the request's Host.
func TestPublicOriginPort_FR_ACC_02(t *testing.T) {
	for host, want := range map[string]string{
		"crm.example.test":          "https://crm.example.test",
		"crm.example.test:443":      "https://crm.example.test",
		"crm.example.test:8443":     "https://crm.example.test:8443",
		"crm.example.test:evil.com": "https://crm.example.test",
		"crm.example.test:0":        "https://crm.example.test",
		"crm.example.test:65536":    "https://crm.example.test",
		"crm.example.test:08443":    "https://crm.example.test",
	} {
		r := httptest.NewRequest("GET", "https://crm.example.test/", nil)
		r.Host = host
		if got := publicOrigin(r, "crm.example.test"); got != want {
			t.Errorf("Host %q: got %q, want %q", host, got, want)
		}
	}
}
