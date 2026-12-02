package config

import (
	"errors"
	"fmt"
	"net"
	"time"
)

// EnvPrefix is the environment variable prefix shared by all binaries.
const EnvPrefix = "ZERORAY"

// Log configures structured logging.
type Log struct {
	// Level is debug, info, warn or error.
	Level string `yaml:"level"`
	// RedactKeys adds attribute keys whose values are never logged.
	RedactKeys []string `yaml:"redact_keys"`
}

// DefaultObservabilityAddr keeps the observability listener on the loopback
// interface unless the deployment configures TLS (ADR-0008).
const DefaultObservabilityAddr = "127.0.0.1:9090"

// Observability configures the separate listener for /healthz, /readyz,
// /metrics and /status.json (specification section 5.11,
// api/spec/observability.md section 1).
type Observability struct {
	ListenAddr string `yaml:"listen_addr"`
	// TLS is required when ListenAddr is not a loopback address, because all
	// traffic between hosts is TLS 1.3 (NFR-SEC-01, ADR-0008). Only
	// cert_file and key_file apply; scrapers are not authenticated.
	TLS TLS `yaml:"tls"`
}

// Validate checks Observability.
func (o Observability) Validate() error {
	const name = "observability"
	if err := ValidateListenAddr(name+".listen_addr", o.ListenAddr, true); err != nil {
		return err
	}
	if err := o.TLS.Validate(); err != nil {
		return fmt.Errorf("%s.%w", name, err)
	}
	if o.TLS.ClientCAFile != "" {
		return fmt.Errorf("%s.tls.client_ca_file is not supported: the observability listener does not authenticate scrapers", name)
	}
	if !o.TLS.Configured() && !IsLoopbackAddr(o.ListenAddr) {
		return fmt.Errorf("%s.listen_addr %q is not a loopback address, so %s.tls.cert_file and key_file are required (NFR-SEC-01)", name, o.ListenAddr, name)
	}
	return nil
}

// IsLoopbackAddr reports whether a host:port listen address binds only to a
// loopback interface. Only literal loopback IPs count: a host name could
// resolve elsewhere, and an empty host, 0.0.0.0 and :: bind to all
// interfaces.
func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// TLS names the certificate files of a TLS listener or client. The internal CA
// (WS11) issues them; the platform only loads and checks them.
type TLS struct {
	CertFile     string `yaml:"cert_file"`
	KeyFile      string `yaml:"key_file"`
	ClientCAFile string `yaml:"client_ca_file"`
}

// Configured reports whether a certificate and key are named.
func (t TLS) Configured() bool { return t.CertFile != "" || t.KeyFile != "" }

// Validate checks that certificate and key are named together.
func (t TLS) Validate() error {
	if (t.CertFile == "") != (t.KeyFile == "") {
		return errors.New("tls: cert_file and key_file must be set together")
	}
	return nil
}

// Server configures a component's main TLS listener.
type Server struct {
	// ListenAddr is host:port; empty disables the listener.
	ListenAddr string `yaml:"listen_addr"`
	TLS        TLS    `yaml:"tls"`
	// ShutdownTimeout bounds graceful shutdown after SIGTERM.
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
}

// Common holds the settings every binary shares.
type Common struct {
	Log           Log           `yaml:"log"`
	Observability Observability `yaml:"observability"`
}

// DefaultCommon returns the defaults for Common.
func DefaultCommon() Common {
	return Common{
		Log:           Log{Level: "info"},
		Observability: Observability{ListenAddr: DefaultObservabilityAddr},
	}
}

// Validate checks Common.
func (c Common) Validate() error {
	if err := c.Observability.Validate(); err != nil {
		return err
	}
	switch c.Log.Level {
	case "", "debug", "info", "warn", "warning", "error":
	default:
		return fmt.Errorf("log.level: unknown level %q", c.Log.Level)
	}
	return nil
}

// Validate checks a Server. A listener without a certificate is rejected,
// because all traffic is TLS 1.3 (NFR-SEC-01).
func (s Server) Validate(name string) error {
	if err := ValidateListenAddr(name+".listen_addr", s.ListenAddr, false); err != nil {
		return err
	}
	if err := s.TLS.Validate(); err != nil {
		return fmt.Errorf("%s.%w", name, err)
	}
	if s.ListenAddr != "" && !s.TLS.Configured() {
		return fmt.Errorf("%s: listen_addr is set but tls.cert_file and tls.key_file are not", name)
	}
	if s.ShutdownTimeout < 0 {
		return fmt.Errorf("%s.shutdown_timeout must not be negative", name)
	}
	return nil
}

// ValidateListenAddr checks a host:port listen address.
func ValidateListenAddr(name, addr string, required bool) error {
	if addr == "" {
		if required {
			return fmt.Errorf("%s is required", name)
		}
		return nil
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}
