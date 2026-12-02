//go:build pkcs11

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// TestPolicyGeoIPDatabaseWired proves that policy.geoip_database reaches
// WS3's policy engine for the country rule (FR-POL-02): a configured
// database that cannot be opened stops the start instead of leaving every
// country rule silently false, the no-database case of FR-POL-01 (section
// 5.3, ADR-0032). Run with make test-pkcs11.
func TestPolicyGeoIPDatabaseWired(t *testing.T) {
	module, token, pin := os.Getenv("ZERORAY_TEST_PKCS11_MODULE"), os.Getenv("ZERORAY_TEST_PKCS11_TOKEN_LABEL"), os.Getenv("ZERORAY_TEST_PKCS11_PIN")
	if module == "" || token == "" || pin == "" {
		t.Skip("ZERORAY_TEST_PKCS11_* not set; skipping SoftHSM2 test")
	}
	dir := t.TempDir()
	pinFile := filepath.Join(dir, "pin")
	if err := os.WriteFile(pinFile, []byte(pin+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "GeoLite2-Country.mmdb")
	err := run(t.Context(), nil, apptest.Env(map[string]string{
		"ZERORAY_DATABASE_URL":                    pgtest.Start(t),
		"ZERORAY_DATABASE_MIGRATIONS_DIR":         "../../db/migrations",
		"ZERORAY_BASE_DOMAIN":                     "access.example.com",
		"ZERORAY_KEY_PROVIDER_TYPE":               "pkcs11",
		"ZERORAY_KEY_PROVIDER_PKCS11_MODULE_PATH": module,
		"ZERORAY_KEY_PROVIDER_PKCS11_TOKEN_LABEL": token,
		"ZERORAY_KEY_PROVIDER_PKCS11_PIN_FILE":    pinFile,
		"ZERORAY_KEY_PROVIDER_PKCS11_KEY_LABEL":   "controlplane-test-geoip-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		"ZERORAY_POLICY_GEOIP_DATABASE":           missing,
	}), &apptest.SyncBuffer{}, nil)
	if err == nil || !strings.Contains(err.Error(), "GeoLite2-Country.mmdb") {
		t.Fatalf("start with an unreadable GeoIP database: %v", err)
	}
}
