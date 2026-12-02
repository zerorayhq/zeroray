//go:build pkcs11

package main

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// TestMasterKeyRotationWiring covers FR-CRT-04 and NFR-SEC-04 (#131, #132,
// ADR-0046) end to end in the control plane: `controlplane pki
// rotate-master-key` starts a rotation while the control plane runs; the
// replica's master key loop switches to the new key and re-wraps WS1's
// sealed application credentials and WS3's webhook secrets (#168);
// `pki master-key-status` shows the finished rotation and the digest of an
// unreadable webhook secret; `pki retire-master-key` refuses while sealed
// stores lack re-wrap support (failing closed) and while unreadable rows are
// not accepted, and destroys the configured key in the token with the flags
// after the label as ADR-0046 decision 6 writes them; a restart then opens the installation's current key instead of
// key_provider.pkcs11.key_label and still opens the re-wrapped value.
// Run with make test-pkcs11.
func TestMasterKeyRotationWiring(t *testing.T) {
	cfg := envelope.PKCS11Config{
		ModulePath: os.Getenv("ZERORAY_TEST_PKCS11_MODULE"),
		TokenLabel: os.Getenv("ZERORAY_TEST_PKCS11_TOKEN_LABEL"),
		PIN:        os.Getenv("ZERORAY_TEST_PKCS11_PIN"),
		KeyLabel:   "controlplane-test-rotate-master-" + strconv.FormatInt(time.Now().UnixNano(), 36),
	}
	if cfg.ModulePath == "" || cfg.TokenLabel == "" || cfg.PIN == "" {
		t.Skip("ZERORAY_TEST_PKCS11_* not set; skipping SoftHSM2 test")
	}
	poll, grace := masterKeyPoll, masterKeySwitchGrace
	masterKeyPoll, masterKeySwitchGrace = 100*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { masterKeyPoll, masterKeySwitchGrace = poll, grace })

	pinFile := t.TempDir() + "/pin"
	if err := os.WriteFile(pinFile, []byte(cfg.PIN+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dsn := pgtest.Start(t)
	env := map[string]string{
		"ZERORAY_DATABASE_URL":                    dsn,
		"ZERORAY_DATABASE_MIGRATIONS_DIR":         "../../db/migrations",
		"ZERORAY_BASE_DOMAIN":                     "access.example.com",
		"ZERORAY_KEY_PROVIDER_TYPE":               "pkcs11",
		"ZERORAY_KEY_PROVIDER_PKCS11_MODULE_PATH": cfg.ModulePath,
		"ZERORAY_KEY_PROVIDER_PKCS11_TOKEN_LABEL": cfg.TokenLabel,
		"ZERORAY_KEY_PROVIDER_PKCS11_PIN_FILE":    pinFile,
		"ZERORAY_KEY_PROVIDER_PKCS11_KEY_LABEL":   cfg.KeyLabel,
	}
	cli := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		err := run(t.Context(), append([]string{"pki"}, args...), apptest.Env(env), &out, nil)
		return out.String(), err
	}
	if _, err := cli(rotateMasterKeyCommand); err == nil || !strings.Contains(err.Error(), "no master key yet") {
		t.Fatalf("rotate before the first start: %v", err)
	}

	start := func() *apptest.Process {
		t.Helper()
		p := apptest.Start(t, run, env)
		waitReady(t, p, `"pkcs11":"ok"`)
		return p
	}
	p := start()

	// An application whose credentials are sealed under the configured key.
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	old, oldKP, err := openExistingMasterKey(cfg)
	if err != nil {
		t.Fatal(err)
	}
	const group, appID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74", "0193a3e5-6c1e-7a40-9b6e-000000000001"
	aad := []byte("zeroray/applications/credentials/" + appID)
	sealed, err := old.Seal(ctx, []byte("ssh credentials"), aad)
	if err != nil {
		t.Fatal(err)
	}
	// Two webhook secrets: one readable, one sealed for another value, so
	// no master key opens it under its own associated data.
	const hookOK, hookBad = "0193a3e5-6c1e-7a40-9b6e-000000000011", "0193a3e5-6c1e-7a40-9b6e-000000000012"
	hookAAD := func(id string) []byte { return []byte("webhook_endpoints/" + id + "/hmac_secret") }
	hookSealed, err := old.Seal(ctx, []byte("hmac secret"), hookAAD(hookOK))
	if err != nil {
		t.Fatal(err)
	}
	badSealed, err := old.Seal(ctx, []byte("hmac secret"), hookAAD(hookOK))
	_ = oldKP.Close()
	if err != nil {
		t.Fatal(err)
	}
	for i, h := range []struct {
		id     string
		sealed []byte
	}{{hookOK, hookSealed}, {hookBad, badSealed}} {
		if _, err := conn.Exec(ctx, `INSERT INTO webhook_endpoints (id, name, url, hmac_secret, timeout_ms, default_ttl_seconds,
				inbound_auth, revision, created_at, updated_at) VALUES ($1, $2, 'https://hook.example.com/', $3, 1000, 60, 'hmac', 1, now(), now())`,
			h.id, "hook"+strconv.Itoa(i), h.sealed); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.InsertRayGroup(ctx, conn, store.RayGroup{ID: group, Name: "dc1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InsertApplication(ctx, conn, store.Application{
		ID: appID, Name: "app", Slug: "app", Protocol: "ssh", TargetHost: "host.internal.example.com", TargetPort: 22,
		RayGroupID: group, Enabled: true, CredentialsSealed: sealed, PasswordSet: true,
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := cli(masterKeyStatusCommand); err == nil || !strings.Contains(err.Error(), "no rotation has run yet") {
		t.Fatalf("status before a rotation: %v", err)
	}
	out, err := cli(rotateMasterKeyCommand)
	if err != nil {
		t.Fatal(err)
	}
	label := strings.SplitN(out, "\n", 2)[0]
	if label == "" || label == cfg.KeyLabel {
		t.Fatalf("rotate-master-key printed %q", out)
	}

	// The running replica follows the rotation and re-wraps the value.
	readKeyID := func() string {
		t.Helper()
		var v []byte
		if err := conn.QueryRow(ctx, `SELECT credentials_sealed FROM applications WHERE id = $1`, appID).Scan(&v); err != nil {
			t.Fatal(err)
		}
		id, err := envelope.KeyIDOf(v)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		var finished bool
		if err := conn.QueryRow(ctx, `SELECT rewrap_finished_at IS NOT NULL FROM master_keys WHERE label = $1`, label).Scan(&finished); err != nil {
			t.Fatal(err)
		}
		if finished {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("re-wrap under %s did not finish; credentials under %s; logs:\n%s", label, readKeyID(), p.Logs.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got := readKeyID(); got != label {
		t.Fatalf("credentials sealed under %q after the rotation, want %q", got, label)
	}
	readHook := func(id string) []byte {
		t.Helper()
		var v []byte
		if err := conn.QueryRow(ctx, `SELECT hmac_secret FROM webhook_endpoints WHERE id = $1`, id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if got, err := envelope.KeyIDOf(readHook(hookOK)); err != nil || got != label {
		t.Fatalf("webhook secret sealed under %q after the rotation (%v), want %q", got, err, label)
	}
	if !strings.Contains(p.Logs.String(), "switched to the current master key") {
		t.Fatalf("replica did not log the switch:\n%s", p.Logs.String())
	}
	status, err := cli(masterKeyStatusCommand)
	if err != nil {
		t.Fatal(err)
	}
	status = strings.Join(strings.Fields(status), " ")
	badRow := "webhook_endpoints/" + hookBad + "/hmac_secret"
	for _, want := range []string{"LABEL", label + " current ", cfg.KeyLabel + " older ", "Unreadable rows", badRow} {
		if !strings.Contains(status, want) {
			t.Fatalf("master-key-status lacks %q:\n%s", want, status)
		}
	}

	// Stores without re-wrap support keep older keys needed: retire
	// refuses, failing closed.
	if !strings.Contains(status, "Not re-wrapped") || !strings.Contains(status, "ws9/recordings") || strings.Contains(status, "ws3/webhooks") {
		t.Fatalf("status does not name the stores without re-wrap support:\n%s", status)
	}
	if _, err := cli(retireMasterKeyCommand, cfg.KeyLabel); err == nil || !strings.Contains(err.Error(), "-operator is required") {
		t.Fatalf("retire without an operator: %v", err)
	}
	retire := func(label string) (string, error) {
		return cli(retireMasterKeyCommand, "-operator", "test-operator", "-reason", "rotation test", label)
	}
	if _, err := retire(cfg.KeyLabel); err == nil || !strings.Contains(err.Error(), "refused") ||
		!strings.Contains(err.Error(), "ws9/recordings") {
		t.Fatalf("retire with stores lacking re-wrap support: %v", err)
	}
	if _, _, err := openExistingMasterKey(cfg); err != nil {
		t.Fatalf("refused retire destroyed the key: %v", err)
	}
	// With every store covered (here: the stores with a rewrapper), retire
	// refuses the current key and the unreadable row until its digest is
	// accepted.
	inventory := sealedStores
	sealedStores = func(d pluginDeps) []sealedStore {
		var out []sealedStore
		for _, s := range inventory(d) {
			if s.rewrapper != nil {
				out = append(out, s)
			}
		}
		return out
	}
	t.Cleanup(func() { sealedStores = inventory })
	if _, err := retire(label); err == nil || !strings.Contains(err.Error(), "current master key") {
		t.Fatalf("retire the current key: %v", err)
	}
	if _, err := retire(cfg.KeyLabel); err == nil || !strings.Contains(err.Error(), badRow) {
		t.Fatalf("retire with an unaccepted unreadable row: %v", err)
	}
	digest := ""
	for _, line := range strings.Split(status, "-accept-unreadable ")[1:] {
		digest = strings.TrimRight(strings.Fields(line)[0], "):")
	}
	if digest == "" {
		t.Fatalf("status shows no digest:\n%s", status)
	}
	if _, err := cli(retireMasterKeyCommand, cfg.KeyLabel, "-operator", "test-operator", "-accept-unreadable", strings.Repeat("0", len(digest))); err == nil {
		t.Fatal("retire accepted a wrong digest")
	}
	if _, _, err := openExistingMasterKey(cfg); err != nil {
		t.Fatalf("refused retire destroyed the key: %v", err)
	}
	if _, err := cli(retireMasterKeyCommand, cfg.KeyLabel, "-operator", "test-operator", "-reason", "rotation test", "-accept-unreadable", digest); err != nil {
		t.Fatal(err)
	}
	if status, err = cli(masterKeyStatusCommand); err != nil || !strings.Contains(strings.Join(strings.Fields(status), " "), cfg.KeyLabel+" retired ") {
		t.Fatalf("status after retire: %v\n%s", err, status)
	}
	if err := p.Stop(); err != nil {
		t.Fatal(err)
	}

	// The configured key is gone from the token: the restart opens the
	// installation's current key.
	p = start()
	defer func() { _ = p.Stop() }()
	cur, curKP, err := openExistingMasterKey(envelope.PKCS11Config{
		ModulePath: cfg.ModulePath, TokenLabel: cfg.TokenLabel, PIN: cfg.PIN, KeyLabel: label,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = curKP.Close() }()
	var v []byte
	if err := conn.QueryRow(ctx, `SELECT credentials_sealed FROM applications WHERE id = $1`, appID).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if plain, err := cur.Open(ctx, v, aad); err != nil || string(plain) != "ssh credentials" {
		t.Fatalf("open re-wrapped credentials: %q %v", plain, err)
	}
	if plain, err := cur.Open(ctx, readHook(hookOK), hookAAD(hookOK)); err != nil || string(plain) != "hmac secret" {
		t.Fatalf("open re-wrapped webhook secret: %q %v", plain, err)
	}
	if _, _, err := openExistingMasterKey(cfg); err == nil {
		t.Fatal("the retired key still opens")
	}
}
