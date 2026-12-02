package config

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type testConfig struct {
	Common   `yaml:",inline"`
	Server   Server        `yaml:"server"`
	Name     string        `yaml:"name"`
	Replicas int           `yaml:"replicas"`
	Enabled  bool          `yaml:"enabled"`
	Interval time.Duration `yaml:"interval"`
	Peers    []string      `yaml:"peers"`
	Secret   string        `yaml:"secret"`
}

func (c *testConfig) Validate() error {
	if err := c.Common.Validate(); err != nil {
		return err
	}
	return c.Server.Validate("server")
}

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPrecedenceDefaultsFileEnv(t *testing.T) {
	path := writeFile(t, "c.yaml", `
log:
  level: debug
name: from-file
replicas: 2
interval: 5s
peers: [a, b]
server:
  listen_addr: ":8443"
  tls: {cert_file: c.pem, key_file: k.pem}
`)
	secretFile := writeFile(t, "secret", "  file-secret\n")
	c := &testConfig{Common: DefaultCommon(), Name: "default"}
	err := Load(path, "ZERORAY", env(map[string]string{
		"ZERORAY_REPLICAS":                "3",
		"ZERORAY_ENABLED":                 "true",
		"ZERORAY_PEERS":                   "x, y,",
		"ZERORAY_SERVER_SHUTDOWN_TIMEOUT": "7s",
		"ZERORAY_SECRET_FILE":             secretFile,
	}), c)
	if err != nil {
		t.Fatal(err)
	}
	want := testConfig{
		Common:   Common{Log: Log{Level: "debug"}, Observability: Observability{ListenAddr: DefaultObservabilityAddr}},
		Server:   Server{ListenAddr: ":8443", TLS: TLS{CertFile: "c.pem", KeyFile: "k.pem"}, ShutdownTimeout: 7 * time.Second},
		Name:     "from-file",
		Replicas: 3,
		Enabled:  true,
		Interval: 5 * time.Second,
		Peers:    []string{"x", "y"},
		Secret:   "file-secret",
	}
	if !reflect.DeepEqual(*c, want) {
		t.Fatalf("got %+v\nwant %+v", *c, want)
	}
}

func TestErrors(t *testing.T) {
	cases := map[string]struct {
		file string
		env  map[string]string
		want string
	}{
		"unknown key":     {file: "nam: typo\n", want: "nam"},
		"bad int":         {env: map[string]string{"ZERORAY_REPLICAS": "many"}, want: "ZERORAY_REPLICAS"},
		"bad duration":    {env: map[string]string{"ZERORAY_INTERVAL": "5"}, want: "ZERORAY_INTERVAL"},
		"value and file":  {env: map[string]string{"ZERORAY_SECRET": "a", "ZERORAY_SECRET_FILE": "/x"}, want: "both"},
		"missing file":    {env: map[string]string{"ZERORAY_SECRET_FILE": "/does/not/exist"}, want: "SECRET_FILE"},
		"validation":      {env: map[string]string{"ZERORAY_LOG_LEVEL": "loud"}, want: "log.level"},
		"tls missing":     {env: map[string]string{"ZERORAY_SERVER_LISTEN_ADDR": ":443"}, want: "tls.cert_file"},
		"bad listen addr": {env: map[string]string{"ZERORAY_OBSERVABILITY_LISTEN_ADDR": "9090"}, want: "observability.listen_addr"},
		// NFR-SEC-01: the observability listener leaves the host only over TLS.
		"observability all interfaces without tls": {env: map[string]string{"ZERORAY_OBSERVABILITY_LISTEN_ADDR": ":9090"}, want: "observability.tls.cert_file"},
		"observability pod ip without tls":         {env: map[string]string{"ZERORAY_OBSERVABILITY_LISTEN_ADDR": "10.42.0.7:9090"}, want: "observability.tls.cert_file"},
		"observability client ca":                  {env: map[string]string{"ZERORAY_OBSERVABILITY_TLS_CLIENT_CA_FILE": "/ca.pem"}, want: "client_ca_file"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := ""
			if tc.file != "" {
				path = writeFile(t, "c.yaml", tc.file)
			}
			c := &testConfig{Common: DefaultCommon()}
			err := Load(path, "ZERORAY", env(tc.env), c)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got error %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestEmptyFileKeepsDefaults(t *testing.T) {
	c := &testConfig{Common: DefaultCommon()}
	if err := Load(writeFile(t, "c.yaml", ""), "ZERORAY", env(nil), c); err != nil {
		t.Fatal(err)
	}
	if c.Observability.ListenAddr != DefaultObservabilityAddr {
		t.Fatalf("default lost: %+v", c)
	}
}

func TestEnvNames(t *testing.T) {
	names := EnvNames("ZERORAY", &testConfig{})
	for _, want := range []string{"ZERORAY_LOG_LEVEL", "ZERORAY_SERVER_TLS_CERT_FILE", "ZERORAY_PEERS"} {
		found := false
		for _, n := range names {
			found = found || n == want
		}
		if !found {
			t.Errorf("EnvNames missing %s in %v", want, names)
		}
	}
}

type envOnlyConfig struct {
	Key struct {
		PIN   string `yaml:"pin" zeroray:"env-only"`
		Label string `yaml:"label"`
	} `yaml:"key"`
}

func (*envOnlyConfig) Validate() error { return nil }

// TestEnvOnlySecretRejectedInFile covers NFR-SEC-04: a secret tagged env-only
// (the PKCS#11 PIN) is refused in a configuration file and accepted from the
// environment or a _FILE secret.
func TestEnvOnlySecretRejectedInFile(t *testing.T) {
	inFile := writeFile(t, "c.yaml", "key:\n  pin: \"1234\"\n  label: master\n")
	err := Load(inFile, "ZERORAY", env(nil), &envOnlyConfig{})
	if err == nil || !strings.Contains(err.Error(), "ZERORAY_KEY_PIN") {
		t.Fatalf("PIN in file: err = %v, want rejection naming ZERORAY_KEY_PIN", err)
	}

	noPIN := writeFile(t, "c.yaml", "key:\n  label: master\n")
	pinFile := writeFile(t, "pin", "5678\n")
	c := &envOnlyConfig{}
	if err := Load(noPIN, "ZERORAY", env(map[string]string{"ZERORAY_KEY_PIN_FILE": pinFile}), c); err != nil {
		t.Fatal(err)
	}
	if c.Key.PIN != "5678" || c.Key.Label != "master" {
		t.Fatalf("got %+v", c.Key)
	}
	c = &envOnlyConfig{}
	if err := Load(noPIN, "ZERORAY", env(map[string]string{"ZERORAY_KEY_PIN": "9999"}), c); err != nil || c.Key.PIN != "9999" {
		t.Fatalf("PIN from env: %v %+v", err, c.Key)
	}
}

type secretHolder struct {
	Common `yaml:",inline"`
	DB     struct {
		URL           string `yaml:"url" zeroray:"secret"`
		MigrationsDir string `yaml:"migrations_dir"`
	} `yaml:"database"`
	Key struct {
		PIN string `yaml:"pin" zeroray:"env-only"`
	} `yaml:"key"`
	HMACSecret string `yaml:"hmac_secret"`
}

func (s secretHolder) LogValue() slog.Value { return LogValue(s) }

// TestLogValueRedactsSecrets covers NFR-SEC-04: logging a whole configuration
// struct prints no secret, by tag or by sensitive key name.
func TestLogValueRedactsSecrets(t *testing.T) {
	var c secretHolder
	c.Common = DefaultCommon()
	c.DB.URL = "postgres://u:s3cr3t-value@h/db"
	c.DB.MigrationsDir = "/migrations"
	c.Key.PIN = "s3cr3t-value"
	c.HMACSecret = "s3cr3t-value"
	var buf bytes.Buffer
	l := slog.New(slog.NewJSONHandler(&buf, nil))
	l.Info("config", "config", c)
	l.Info("config", "config", &c)
	out := buf.String()
	if strings.Contains(out, "s3cr3t-value") {
		t.Fatalf("secret leaked: %s", out)
	}
	for _, want := range []string{`"migrations_dir":"/migrations"`, `"url":"[REDACTED]"`, `"pin":"[REDACTED]"`, `"listen_addr":"127.0.0.1:9090"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s in %s", want, out)
		}
	}
}

// TestObservabilityListener covers NFR-SEC-01 for the observability listener
// (ADR-0008): loopback addresses need no TLS, every other address does.
func TestObservabilityListener(t *testing.T) {
	for addr, loopback := range map[string]bool{
		"127.0.0.1:9090": true, "[::1]:9090": true, "127.0.0.2:9090": true, "localhost:9090": false,
		":9090": false, "0.0.0.0:9090": false, "[::]:9090": false, "10.42.0.7:9090": false, "metrics.example.test:9090": false,
	} {
		if got := IsLoopbackAddr(addr); got != loopback {
			t.Errorf("IsLoopbackAddr(%q) = %v, want %v", addr, got, loopback)
		}
		err := Observability{ListenAddr: addr}.Validate()
		if (err == nil) != loopback {
			t.Errorf("%s without TLS: %v", addr, err)
		}
		if err := (Observability{ListenAddr: addr, TLS: TLS{CertFile: "c.pem", KeyFile: "k.pem"}}).Validate(); err != nil {
			t.Errorf("%s with TLS: %v", addr, err)
		}
	}
}
