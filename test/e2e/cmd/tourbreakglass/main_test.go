package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/zerorayhq/zeroray/internal/controlplane/identity"
)

// TestCredentialsFRADM02NFRQA02: the generated hash and TOTP secret are
// accepted by the control plane's configuration check, every file has mode
// 0600 in a 0700 directory, and tour.json carries what the tour's break_glass
// entry needs.
func TestCredentialsFRADM02NFRQA02(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	cfg := identity.Config{BreakGlassPasswordHash: c.PasswordHash, BreakGlassTOTPSecret: c.TOTPSecret}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the control plane refuses the generated credentials: %v", err)
	}
	if c.Username != "breakglass" || len(c.Password) < 32 {
		t.Fatalf("username %q, password of %d characters", c.Username, len(c.Password))
	}
	if other, _ := New(); other.Password == c.Password || other.TOTPSecret == c.TOTPSecret {
		t.Fatal("two runs produced the same credentials")
	}

	dir := filepath.Join(t.TempDir(), "break-glass")
	if err := Write(dir, c); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode: %v %v", st, err)
	}
	for _, name := range []string{"password-hash", "totp-secret", "tour.json"} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %v, %v", name, st, err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "tour.json"))
	if err != nil {
		t.Fatal(err)
	}
	var tour map[string]string
	if err := json.Unmarshal(raw, &tour); err != nil {
		t.Fatal(err)
	}
	if tour["username"] != c.Username || tour["password"] != c.Password || tour["totp_seed"] != c.TOTPSecret || len(tour) != 3 {
		t.Fatalf("tour.json has keys %v", keys(tour))
	}
	if err := Write(dir, c); err == nil {
		t.Fatal("Write replaced an existing directory")
	}
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
