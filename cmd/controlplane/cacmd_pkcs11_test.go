//go:build pkcs11

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// caRow is one row of `controlplane pki ca-status`.
type caRow struct{ id, phase, fingerprint, keyLabel string }

// TestComponentCARotationCLI_FR_CRT_04_FR_CRT_05 covers the operator commands of
// ADR-0047 decision 6 (#42 item 4) against SoftHSM2 while a control plane
// runs: `controlplane pki ca-status` lists the roots with the join pin
// fingerprint; `rotate-ca` and `retire-ca` refuse without the operator and
// a reason and pass WS11's refusals on with their codes; a planned
// rotation publishes a root and a second one is refused; an emergency
// rotation signs at once and retires the published root; `retire-ca`
// refuses the old root before retire_after and a forced retirement without
// or with a wrong fingerprint, then retires it with the right one and
// destroys its key in the token. Every step is audited with the operator
// as actor and the reason. Run with make test-pkcs11.
func TestComponentCARotationCLI_FR_CRT_04_FR_CRT_05(t *testing.T) {
	cfg := envelope.PKCS11Config{
		ModulePath: os.Getenv("ZERORAY_TEST_PKCS11_MODULE"),
		TokenLabel: os.Getenv("ZERORAY_TEST_PKCS11_TOKEN_LABEL"),
		PIN:        os.Getenv("ZERORAY_TEST_PKCS11_PIN"),
		KeyLabel:   "controlplane-test-rotate-ca-" + strconv.FormatInt(time.Now().UnixNano(), 36),
	}
	if cfg.ModulePath == "" || cfg.TokenLabel == "" || cfg.PIN == "" {
		t.Skip("ZERORAY_TEST_PKCS11_* not set; skipping SoftHSM2 test")
	}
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
	ctx := t.Context()
	cli := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		err := run(ctx, append([]string{"pki"}, args...), apptest.Env(env), &out, nil)
		return out.String(), err
	}
	p := apptest.Start(t, run, env)
	defer func() { _ = p.Stop() }()
	waitReady(t, p, `"pkcs11":"ok"`)

	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	// status parses ca-status and adds each root's token key label.
	status := func() []caRow {
		t.Helper()
		out, err := cli(caStatusCommand)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if len(lines) < 2 || !strings.HasPrefix(lines[0], "ID") || !strings.Contains(lines[0], "FINGERPRINT") {
			t.Fatalf("ca-status:\n%s", out)
		}
		var rows []caRow
		for _, l := range lines[1:] {
			f := strings.Fields(l)
			r := caRow{id: f[0], phase: f[1], fingerprint: f[2]}
			if err := conn.QueryRow(ctx, `SELECT key_label FROM ca_state WHERE id = $1`, r.id).Scan(&r.keyLabel); err != nil {
				t.Fatal(err)
			}
			rows = append(rows, r)
		}
		return rows
	}
	phases := func(rows []caRow) string {
		var p []string
		for _, r := range rows {
			p = append(p, r.phase)
		}
		return strings.Join(p, ",")
	}
	audited := func(phase, fingerprint, reason string) int {
		t.Helper()
		var n int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'key_rotate' AND outcome = 'success'
			AND actor_type = 'admin' AND actor_id = 'ops@example.com' AND event::jsonb->'details'->>'key' = 'component_ca'
			AND event::jsonb->'details'->>'phase' = $1 AND event::jsonb->'details'->>'fingerprint' = $2
			AND event::jsonb->'details'->>'reason' = $3`, phase, fingerprint, reason).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	first := status()
	if phases(first) != pki.CAPhaseCurrent {
		t.Fatalf("roots after the first start: %+v", first)
	}
	old := first[0]
	if pins, err := cli(trustBundleCommand, "-fingerprint"); err != nil || strings.TrimSpace(pins) != old.fingerprint {
		t.Fatalf("ca-status fingerprint %s, trust-bundle -fingerprint %q %v", old.fingerprint, pins, err)
	}

	// The operator and a reason are required before anything changes.
	for _, args := range [][]string{
		{rotateCACommand},
		{rotateCACommand, "-operator", "ops@example.com"},
		{rotateCACommand, "-reason", "test"},
		{retireCACommand, old.id, "-operator", "ops@example.com"},
	} {
		if _, err := cli(args...); err == nil || !strings.Contains(err.Error(), "-operator and -reason are required") {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if _, err := cli(retireCACommand, "not-an-id", "-operator", "ops@example.com", "-reason", "test"); err == nil || !strings.Contains(err.Error(), "not a root ID") {
		t.Fatalf("retire-ca with a malformed ID: %v", err)
	}
	if got := status(); len(got) != 1 {
		t.Fatalf("refused commands changed the roots: %+v", got)
	}

	// Planned rotation: the new root is published, a second one is refused.
	out, err := cli(rotateCACommand, "-operator", "ops@example.com", "-reason", "planned")
	if err != nil {
		t.Fatal(err)
	}
	rows := status()
	if phases(rows) != "published,current" || !strings.HasPrefix(out, rows[0].fingerprint+"\n") {
		t.Fatalf("after rotate-ca: %+v\n%s", rows, out)
	}
	published := rows[0]
	if n := audited("publish", published.fingerprint, "planned"); n != 1 {
		t.Fatalf("%d publish audit events naming the operator", n)
	}
	if _, err := cli(rotateCACommand, "-operator", "ops@example.com", "-reason", "again"); err == nil ||
		!strings.Contains(err.Error(), "(component_ca_rotation_in_progress)") {
		t.Fatalf("second planned rotation: %v", err)
	}
	if _, err := cli(retireCACommand, published.id, "-operator", "ops@example.com", "-reason", "test"); err == nil ||
		!strings.Contains(err.Error(), "(component_ca_in_use)") {
		t.Fatalf("retire-ca of a published root: %v", err)
	}

	// Emergency rotation: the new root signs at once, the published root is
	// retired, the old one becomes previous.
	out, err = cli(rotateCACommand, "-emergency", "-operator", "ops@example.com", "-reason", "key compromise drill")
	if err != nil {
		t.Fatal(err)
	}
	rows = status()
	byID := map[string]caRow{}
	var emergency caRow
	for _, r := range rows {
		byID[r.id] = r
		if r.phase == pki.CAPhaseCurrent {
			emergency = r
		}
	}
	if emergency.id == "" || !strings.HasPrefix(out, emergency.fingerprint+"\n") || byID[old.id].phase != pki.CAPhasePrevious || byID[published.id].phase != pki.CAPhaseRetired ||
		!strings.Contains(out, "-force -confirm-fingerprint") || !strings.Contains(out, "Restart ALL control plane replicas") ||
		!strings.Contains(out, "Wait until the rays have moved to the new root") || !strings.Contains(out, "every ray that had not moved in step 3") {
		t.Fatalf("after the emergency rotation: %+v\n%s", rows, out)
	}
	if n := audited("publish", emergency.fingerprint, "key compromise drill"); n != 1 {
		t.Fatalf("%d emergency audit events naming the operator", n)
	}

	// Retirement of the compromised root.
	retire := func(extra ...string) error {
		_, err := cli(append([]string{retireCACommand, old.id, "-operator", "ops@example.com", "-reason", "compromised"}, extra...)...)
		return err
	}
	if err := retire(); err == nil || !strings.Contains(err.Error(), "(component_ca_retire_too_early)") {
		t.Fatalf("retire-ca before retire_after: %v", err)
	}
	if err := retire("-force"); err == nil || !strings.Contains(err.Error(), "-force needs -confirm-fingerprint") {
		t.Fatalf("forced retire-ca without confirmation: %v", err)
	}
	if err := retire("-confirm-fingerprint", old.fingerprint); err == nil || !strings.Contains(err.Error(), "only used with -force") {
		t.Fatalf("confirmation without -force: %v", err)
	}
	if err := retire("-force", "-confirm-fingerprint", emergency.fingerprint); err == nil || !strings.Contains(err.Error(), "(confirmation_required)") {
		t.Fatalf("forced retire-ca with the wrong fingerprint: %v", err)
	}
	keys, err := pki.NewPKCS11KeyStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = keys.Close() }()
	if _, err := keys.Signer(ctx, old.keyLabel); err != nil {
		t.Fatalf("a refused retirement destroyed the key: %v", err)
	}
	// Flags after the ID, upper-case fingerprint as typed from a display.
	if _, err := cli(retireCACommand, "-operator", "ops@example.com", old.id, "-reason", "compromised", "-force",
		"-confirm-fingerprint", strings.ToUpper(old.fingerprint)); err != nil {
		t.Fatal(err)
	}
	for _, r := range status() {
		if want := map[string]string{old.id: pki.CAPhaseRetired, published.id: pki.CAPhaseRetired, emergency.id: pki.CAPhaseCurrent}[r.id]; r.phase != want {
			t.Fatalf("root %s is %s after retire-ca, want %s", r.id, r.phase, want)
		}
	}
	if _, err := keys.Signer(ctx, old.keyLabel); !errors.Is(err, pki.ErrKeyNotFound) {
		t.Fatalf("retired root key still in the token: %v", err)
	}
	if out, err := cli(retireCACommand, old.id, "-operator", "ops@example.com", "-reason", "again"); err != nil || !strings.Contains(out, "already retired") {
		t.Fatalf("retire-ca of a retired root: %v %s", err, out)
	}
	if n := audited("retire", old.fingerprint, "compromised"); n != 1 {
		t.Fatalf("%d retire audit events naming the operator", n)
	}
	if pins, err := cli(trustBundleCommand, "-fingerprint"); err != nil || strings.TrimSpace(pins) != emergency.fingerprint {
		t.Fatalf("trust bundle after the retirement: %q %v", pins, err)
	}
	// The running control plane was never restarted and is still ready.
	waitReady(t, p, `"pkcs11":"ok"`)
}
