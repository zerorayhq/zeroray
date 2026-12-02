package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

type fakeRotation struct {
	switched  bool
	syncErr   error
	report    pki.RewrapReport
	rewrapErr error
	rewraps   int
}

func (f *fakeRotation) SyncMasterKey(context.Context) (bool, error) { return f.switched, f.syncErr }

func (f *fakeRotation) RewrapMasterKeyIfDue(context.Context) (pki.RewrapReport, error) {
	f.rewraps++
	return f.report, f.rewrapErr
}

// TestMasterKeyRound covers FR-CRT-04 (ADR-0046): each round follows the
// current master key and then takes part in a due re-wrap pass; a replica
// that cannot switch does not re-wrap, and failures are logged, not fatal.
func TestMasterKeyRound(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))

	f := &fakeRotation{switched: true, report: pki.RewrapReport{Ran: true, Finished: true, Target: "k2", Rewrapped: 3}}
	masterKeyRound(t.Context(), f, logger)
	if f.rewraps != 1 || !strings.Contains(logs.String(), "switched to the current master key") ||
		!strings.Contains(logs.String(), "rewrapped=3") || !strings.Contains(logs.String(), "finished=true") {
		t.Fatalf("rewraps %d, logs:\n%s", f.rewraps, logs.String())
	}

	logs.Reset()
	f = &fakeRotation{syncErr: errors.New("token unavailable")}
	masterKeyRound(t.Context(), f, logger)
	if f.rewraps != 0 || !strings.Contains(logs.String(), "token unavailable") {
		t.Fatalf("rewraps %d after a failed switch, logs:\n%s", f.rewraps, logs.String())
	}

	logs.Reset()
	f = &fakeRotation{rewrapErr: errors.New("db down")}
	masterKeyRound(t.Context(), f, logger)
	if !strings.Contains(logs.String(), "db down") {
		t.Fatalf("logs:\n%s", logs.String())
	}

	logs.Reset()
	f = &fakeRotation{}
	masterKeyRound(t.Context(), f, logger)
	if logs.Len() != 0 {
		t.Fatalf("an idle round logged:\n%s", logs.String())
	}
}

// TestMasterKeyLoop covers FR-CRT-04: the loop runs a round at once and
// every masterKeyPoll until its context ends.
func TestMasterKeyLoop(t *testing.T) {
	poll := masterKeyPoll
	masterKeyPoll = 10 * time.Millisecond
	t.Cleanup(func() { masterKeyPoll = poll })
	f := &fakeRotation{}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	masterKeyLoop(f, slog.New(slog.DiscardHandler))(ctx)
	if f.rewraps < 3 {
		t.Fatalf("%d rounds in 200ms with a 10ms poll", f.rewraps)
	}
}

// TestWriteMasterKeys covers the master-key-status output of FR-CRT-04
// master key rotation (ADR-0046).
func TestWriteMasterKeys(t *testing.T) {
	at := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	later := at.Add(time.Minute)
	zero, two := 0, 2
	var out bytes.Buffer
	err := writeMasterKeys(&out, []pki.MasterKey{
		{Label: "k1", ActivatedAt: at, DeactivatedAt: &later, RetiredAt: &later},
		{Label: "k2", ActivatedAt: at, DeactivatedAt: &later},
		{Label: "k3", Current: true, ActivatedAt: later, SwitchAfter: &later, RewrapFinishedAt: &later, RewrapRemaining: &zero},
		{Label: "k4", Current: true, ActivatedAt: later, RewrapRemaining: &two, RewrapFailed: []string{"a", "b"}, RewrapFailedDigest: pki.UnreadableDigest([]string{"a", "b"})},
	})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// The table, then the unreadable rows with the digest that accepts them.
	if len(lines) != 9 || !strings.Contains(lines[6], "to k4 (accept with -accept-unreadable "+pki.UnreadableDigest([]string{"a", "b"})+")") ||
		strings.TrimSpace(lines[7]) != "a" || strings.TrimSpace(lines[8]) != "b" {
		t.Fatalf("output:\n%s", out.String())
	}
	for i, want := range []string{"k1 retired ", "k2 older ", "k3 current 20", "k4 current, re-wrap pending "} {
		if !strings.HasPrefix(strings.Join(strings.Fields(lines[i+1]), " "), want) {
			t.Fatalf("line %d = %q, want prefix %q", i+1, lines[i+1], want)
		}
	}
	if !strings.Contains(lines[3], "2026-11-26T12:01:00Z") || !strings.Contains(lines[4], " 2 ") {
		t.Fatalf("output:\n%s", out.String())
	}
	if err := writeMasterKeys(&out, nil); err == nil {
		t.Fatal("no error without master keys")
	}
}

// TestMasterKeyCommandArgs covers the argument checks of the FR-CRT-04
// master key subcommands, which run before any connection is made.
func TestMasterKeyCommandArgs(t *testing.T) {
	env := func(string) (string, bool) { return "", false }
	for _, args := range [][]string{
		{"pki", rotateMasterKeyCommand, "extra"},
		{"pki", masterKeyStatusCommand, "extra"},
		{"pki", retireMasterKeyCommand},
		{"pki", retireMasterKeyCommand, "a", "b"},
		{"pki", retireMasterKeyCommand, "-unknown", "a"},
		{"pki", retireMasterKeyCommand, "a"}, // no -operator
		{"pki", retireMasterKeyCommand, "a", "-operator", " "},
		{"pki", retireMasterKeyCommand, "a", "-operator", "x", "b"},
		{"pki", retireMasterKeyCommand, "-operator", "x", "--", "a", "-reason", "y"},
		{"pki", rotateMasterKeyCommand, "-operator", "x"},
	} {
		if err := run(t.Context(), args, env, &bytes.Buffer{}, nil); err == nil || !strings.Contains(err.Error(), "pki "+args[1]) {
			t.Fatalf("%v: %v", args, err)
		}
	}
	// ADR-0046 decision 6 writes the flags after the label; both orders
	// parse the same.
	for _, args := range [][]string{
		{"k1", "-operator", "alice", "-reason", "r", "-accept-unreadable", "d1"},
		{"-operator", "alice", "k1", "-reason", "r", "--accept-unreadable", "d1"},
		{"-operator", "alice", "-reason", "r", "-accept-unreadable", "d1", "--", "k1"},
	} {
		rest, f, err := parseMasterKeyArgs(retireMasterKeyCommand, args, 1)
		if err != nil || len(rest) != 1 || rest[0] != "k1" || *f.operator != "alice" || *f.reason != "r" || *f.acceptUnreadable != "d1" {
			t.Fatalf("%v: %v %v %+v", args, err, rest, f)
		}
	}
	if err := run(t.Context(), []string{"pki", masterKeyStatusCommand}, env, &bytes.Buffer{}, nil); err == nil ||
		!strings.Contains(err.Error(), "needs database.url and key_provider.type pkcs11") {
		t.Fatalf("status without configuration: %v", err)
	}
}

// TestSealedStoreInventory covers NFR-SEC-04 and FR-CRT-04 (ADR-0046): the
// inventory names every store sealed under the master key outside WS11,
// WS1's and WS3's (#168) have a rewrapper once the database and envelope
// are there, and the stores without one are reported, which makes
// retire-master-key refuse.
func TestSealedStoreInventory(t *testing.T) {
	stores := sealedStores(pluginDeps{})
	var names []string
	for _, s := range stores {
		names = append(names, s.name)
	}
	if got := strings.Join(names, ","); got != "ws1/applications,ws2/identity,ws3/webhooks,ws9/recordings" {
		t.Fatalf("inventory %s", got)
	}
	// Without a store and envelope even WS1's rewrapper is missing.
	if got := uncoveredStores(stores); len(got) != 4 || len(rewrappers(pluginDeps{})) != 0 {
		t.Fatalf("uncovered %v", got)
	}
	if got := uncoveredStores(stores[1:2]); len(got) != 1 || !strings.Contains(got[0], "refresh tokens") {
		t.Fatalf("uncovered %v", got)
	}
	kp, err := envelope.NewRandomSoftwareProvider("test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	d := pluginDeps{pool: &pgxpool.Pool{}, store: &store.Store{}, env: env}
	if got := uncoveredStores(sealedStores(d)); len(got) != 2 || !strings.HasPrefix(got[0], "ws2/identity") || !strings.HasPrefix(got[1], "ws9/recordings") {
		t.Fatalf("uncovered with a database and an envelope: %v", got)
	}
	var names2 []string
	for _, r := range rewrappers(d) {
		names2 = append(names2, r.Name())
	}
	if got := strings.Join(names2, ","); !strings.Contains(got, "ws3/webhook_endpoints") || len(names2) != 2 {
		t.Fatalf("rewrappers %s", got)
	}
	// Without an envelope there is nothing WS3 could reseal with.
	if got := uncoveredStores(sealedStores(pluginDeps{pool: &pgxpool.Pool{}})); len(got) != 4 {
		t.Fatalf("uncovered without an envelope: %v", got)
	}
}
