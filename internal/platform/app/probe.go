package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/health"
)

// HealthcheckCommand is the first argument that makes a binary probe its own
// readiness endpoint and exit, instead of starting. Container images are
// distroless and have no HTTP client, so a Docker HEALTHCHECK or an exec probe
// runs the binary itself (ADR-0008).
const HealthcheckCommand = "healthcheck"

// LiveFlag, right after HealthcheckCommand, makes the probe request /healthz
// (liveness) instead of /readyz (readiness), for Kubernetes liveness probes
// (issue #50, ADR-0008).
const LiveFlag = "-live"

// probeLive records LiveFlag for Probe. SplitHealthcheck sets it on every
// healthcheck command (true or false); the healthcheck process does nothing
// but probe, so process-wide state is enough and the binaries' run
// functions keep their signature. Tests that run a liveness and a readiness
// healthcheck must not do so in parallel.
var probeLive atomic.Bool

// SplitHealthcheck removes a leading HealthcheckCommand, and a LiveFlag (or
// --live) directly after it, from args. The flag selects the liveness path
// for the next Probe.
func SplitHealthcheck(args []string) ([]string, bool) {
	if len(args) == 0 || args[0] != HealthcheckCommand {
		return args, false
	}
	args = args[1:]
	live := len(args) > 0 && (args[0] == LiveFlag || args[0] == "-"+LiveFlag)
	if live {
		args = args[1:]
	}
	probeLive.Store(live)
	return args, true
}

// Probe requests /readyz, or /healthz after `healthcheck -live`, from the
// observability listener configured in obs and returns nil when it answers
// 200. A listener bound to all interfaces is
// reached on the loopback address. With TLS the probe accepts exactly the
// certificate in obs.TLS.CertFile, so it needs no CA. Right after the file is
// replaced the listener may serve the previous certificate for up to the key
// pair's reload interval (10 seconds), and the probe fails until it reloads.
func Probe(ctx context.Context, obs config.Observability) error {
	host, port, err := net.SplitHostPort(obs.ListenAddr)
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	client := &http.Client{Timeout: 5 * time.Second}
	scheme := "http"
	if obs.TLS.Configured() {
		scheme = "https"
		pinned, err := firstCertificate(obs.TLS.CertFile)
		if err != nil {
			return fmt.Errorf("healthcheck: %w", err)
		}
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			// The chain is not verified against a CA; the peer must present
			// the very certificate this process serves, read from its file.
			InsecureSkipVerify: true, //nolint:gosec // replaced by the pin check below
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, pinned) {
					return errors.New("observability listener presented an unexpected certificate")
				}
				return nil
			},
		}}
	}
	path := health.PathReady
	if probeLive.Load() {
		path = health.PathLive
	}
	url := scheme + "://" + net.JoinHostPort(host, port) + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: %s answered %d: %s", path, resp.StatusCode, bytes.TrimSpace(body))
	}
	return nil
}

func firstCertificate(file string) ([]byte, error) {
	data, err := os.ReadFile(file) //nolint:gosec // path comes from the component's own configuration
	if err != nil {
		return nil, err
	}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("%s holds no PEM certificate", file)
		}
		if block.Type == "CERTIFICATE" {
			return block.Bytes, nil
		}
	}
}
