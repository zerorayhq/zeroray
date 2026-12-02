package harness

import (
	"testing"
	"time"
)

// TestTOTPMatchesRFC6238Vectors checks the code generator against the SHA-1
// test vectors of RFC 6238 appendix B (8-digit values, last 6 digits).
//
//reqtrace:ignore
func TestTOTPMatchesRFC6238Vectors(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // ASCII "12345678901234567890"
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		got, err := TOTP(secret, time.Unix(unix, 0))
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("TOTP at %d = %s, want %s", unix, got, want)
		}
	}
	if _, err := TOTP("not base32!", time.Now()); err == nil {
		t.Error("invalid secret accepted")
	}
}

func TestTOTPStoreNeverReusesACode(t *testing.T) {
	s, _ := OpenTOTPStore("")
	now := time.Unix(1_000_000_005, 0)
	slept := time.Duration(0)
	clock := func() time.Time { return now.Add(slept) }
	sleep := func(d time.Duration) { slept += d }
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	a, err := s.Code("bob", secret, clock, sleep)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Code("bob", secret, clock, sleep)
	if err != nil {
		t.Fatal(err)
	}
	if a == b || slept == 0 {
		t.Errorf("second code %s after %s, first %s: want a fresh code after waiting", b, slept, a)
	}
}

func TestTOTPStorePersists(t *testing.T) {
	path := t.TempDir() + "/totp.env"
	s, err := OpenTOTPStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put("bob", "GEZDGNBV"); err != nil {
		t.Fatal(err)
	}
	again, err := OpenTOTPStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := again.Secret("bob"); !ok || v != "GEZDGNBV" {
		t.Errorf("reloaded secret %q %v", v, ok)
	}
}

func TestResolveOverridesHostsAndWildcards(t *testing.T) {
	m, err := ParseResolve("portal.x.test=127.0.0.1:8443, *.x.test=127.0.0.1:9443")
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"portal.x.test:443": "127.0.0.1:8443",
		"crm.x.test:443":    "127.0.0.1:9443",
		"other.test:443":    "other.test:443",
	} {
		if got := Resolve(m, in); got != want {
			t.Errorf("Resolve(%s) = %s, want %s", in, got, want)
		}
	}
	if _, err := ParseResolve("bad"); err == nil {
		t.Error("entry without address accepted")
	}
}

func TestLoadConfigDefaultsToSimAndListsMissingLiveSettings(t *testing.T) {
	c, err := LoadConfig(func(string) string { return "" })
	if err != nil || c.Mode != ModeSim {
		t.Fatalf("empty environment: mode %q, err %v", c.Mode, err)
	}
	_, err = LoadConfig(func(k string) string {
		if k == "ZERORAY_E2E_TARGET" {
			return "live"
		}
		return ""
	})
	if err == nil {
		t.Fatal("live mode without settings accepted")
	}
	env := map[string]string{
		"ZERORAY_E2E_TARGET": "live", "ZERORAY_E2E_ADMIN_URL": "https://admin.x.test/api/admin/v1",
		"ZERORAY_E2E_ADMIN_TOKEN": "t", "ZERORAY_E2E_PORTAL_URL": "https://portal.x.test:8443",
		"ZERORAY_E2E_ALLOWED_PASSWORD": "a", "ZERORAY_E2E_DENIED_PASSWORD": "d",
		"ZERORAY_E2E_TOTP_FILE": "/tmp/t", "ZERORAY_E2E_RAY_CMD": "true", "ZERORAY_E2E_TARGET_HOST": "web",
	}
	c, err = LoadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if c.AppDomain != "x.test" || c.EnrollURL != "https://tunnel.x.test:8443" || c.Allowed.Username != "bob" {
		t.Errorf("derived config: domain %q, enroll %q, allowed %q", c.AppDomain, c.EnrollURL, c.Allowed.Username)
	}
}

func TestSetupFormSecretIsTheRawKey(t *testing.T) {
	// Keycloak's form holds the raw secret; RFC 6238's key "12345678901234567890".
	if got := SecretFromSetupForm("12345678901234567890"); got != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" {
		t.Errorf("SecretFromSetupForm = %s", got)
	}
}

func TestRedactHidesSecrets(t *testing.T) {
	got := Redact("docker: token=oset_abcdef1234 failed", "oset_abcdef1234", "")
	if got != "docker: token=[redacted] failed" {
		t.Errorf("Redact = %q", got)
	}
}
