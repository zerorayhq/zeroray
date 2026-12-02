package app_test

import (
	"os/exec"
	"strings"
	"testing"
)

// forbidden lists import path prefixes that must never be linked into an
// ZeroRay binary: vendor telemetry and error-reporting clients, metric
// push clients, and test-only libraries.
var forbidden = []string{
	"github.com/prometheus/client_golang/prometheus/push",
	"go.opentelemetry.io/otel/exporters",
	"github.com/getsentry/",
	"github.com/segmentio/analytics-go",
	"github.com/posthog/",
	"github.com/DataDog/",
	"github.com/newrelic/",
	"github.com/bugsnag/",
	"github.com/rollbar/",
	"github.com/testcontainers/",
	"github.com/zerorayhq/zeroray/internal/platform/pgtest",
	"github.com/zerorayhq/zeroray/internal/platform/app/apptest",
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest",
}

// TestBinariesLinkNoTelemetryClients covers NFR-OPS-02: no binary links a
// client that could send telemetry to a vendor service. It inspects the
// dependency graph of the three main packages, with and without the pkcs11
// build tag.
func TestBinariesLinkNoTelemetryClients(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	for _, tags := range []string{"", "pkcs11"} {
		args := []string{"list", "-deps", "-tags", tags,
			"github.com/zerorayhq/zeroray/cmd/controlplane",
			"github.com/zerorayhq/zeroray/cmd/dataplane",
			"github.com/zerorayhq/zeroray/cmd/ray",
		}
		out, err := exec.Command("go", args...).CombinedOutput() // #nosec G204 -- fixed arguments.
		if err != nil {
			t.Fatalf("go list: %v\n%s", err, out)
		}
		for _, pkg := range strings.Fields(string(out)) {
			for _, f := range forbidden {
				if strings.HasPrefix(pkg, f) {
					t.Errorf("tags %q: binary depends on forbidden package %s", tags, pkg)
				}
			}
		}
	}
}
