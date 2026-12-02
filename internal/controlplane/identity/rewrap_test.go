package identity

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// TestSealedRewrapper covers FR-CRT-04 and NFR-SEC-04 for WS2's sealed
// values (#131 item 2, ADR-0046): a pass in small batches moves identity
// provider client secrets, active refresh tokens and pending PKCE
// verifiers to the new master key, the values still open (login and
// refresh keep working), a repeated pass changes nothing, a corrupt value
// is reported by RowKey without stopping the pass, and a replica whose
// provider has not switched yet gets ErrNotTargetKey.
func TestSealedRewrapper(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-rw", h.clock.Now)
	f.addUser(&fakeUser{sub: "sub-alice", username: "alice", groups: []string{"g"}})
	h.seedIdP(idpA, f, providerKeycloak)
	h.seedIdP(idpB, newFakeIdP(t, "portal-b", "test-client-secret-rwb", h.clock.Now), providerKeycloak)
	ctx := context.Background()
	res := h.login(f, idpA, "alice", "")
	h.login(f, idpA, "alice", "")
	if _, err := h.client.StartLogin(ctx, &edgev1.StartLoginRequest{IdpId: idpA, Context: testContext}); err != nil {
		t.Fatal(err)
	}
	rw := h.s.SealedRewrapper()
	if rw.Name() != "ws2/identity" {
		t.Errorf("name = %q", rw.Name())
	}

	// idpA has an admin client too (both secret columns are covered).
	adminSealed, err := h.s.sealSecret(ctx, "identity_providers", idpA, "admin_client_secret", "test-admin-secret-rw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(ctx, `UPDATE identity_providers SET admin_client_id = 'admin-a', admin_client_secret_sealed = $2
		WHERE id = $1`, idpA, adminSealed); err != nil {
		t.Fatal(err)
	}
	if err := h.kp.AddKey("k2", bytes.Repeat([]byte{5}, 32)); err != nil {
		t.Fatal(err)
	}
	// Not switched yet: the whole call is refused.
	if _, err := rw.RewrapSealed(ctx, contracts.RewrapRequest{Target: "k2", Batch: 10}); !errors.Is(err, envelope.ErrNotTargetKey) {
		t.Fatalf("before switch: %v, want ErrNotTargetKey", err)
	}
	if err := h.kp.Rotate("k2"); err != nil {
		t.Fatal(err)
	}
	// One corrupt value (unknown key ID inside a well-formed header) and one
	// truncated value.
	if _, err := h.db.Exec(ctx, `UPDATE identity_providers SET client_secret_sealed = $2,
		admin_client_id = 'admin-b', admin_client_secret_sealed = '\x01'::bytea WHERE id = $1`,
		idpB, corruptSealed()); err != nil {
		t.Fatal(err)
	}

	pass := func() (int, []string, int, int) {
		t.Helper()
		total, calls := 0, 0
		var failed []string
		req := contracts.RewrapRequest{Target: "k2", Batch: 2}
		for {
			r, err := rw.RewrapSealed(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			calls++
			total += r.Rewrapped
			failed = append(failed, r.Failed...)
			if r.Next == "" {
				return total, failed, r.Remaining, calls
			}
			if r.Next <= req.After {
				t.Fatalf("cursor did not advance: %q after %q", r.Next, req.After)
			}
			req.After = r.Next
		}
	}
	// 2 secrets of idpA, 2 refresh tokens, 1 PKCE verifier; both values of
	// idpB are broken and counted in Remaining.
	n, failed, remaining, calls := pass()
	slices.Sort(failed)
	wantFailed := []string{"identity_providers/" + idpB + "/admin_client_secret", "identity_providers/" + idpB + "/client_secret"}
	if n != 5 || !slices.Equal(failed, wantFailed) || remaining != 2 || calls < 3 {
		t.Fatalf("first pass: rewrapped %d, failed %v, remaining %d, calls %d", n, failed, remaining, calls)
	}
	if n, failed, remaining, _ = pass(); n != 0 || len(failed) != 2 || remaining != 2 {
		t.Errorf("second pass: rewrapped %d, failed %v, remaining %d", n, failed, remaining)
	}

	// The old key is gone: everything still opens under k2.
	kp2, err := envelope.NewSoftwareProvider("k2", bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	env2, err := envelope.New(kp2)
	if err != nil {
		t.Fatal(err)
	}
	h.s.env = env2
	if err := h.s.RefreshSession(ctx, res.Session.SessionId); err != nil {
		t.Fatal(err)
	}
	var reason *string
	if err := h.db.QueryRow(ctx, `SELECT ended_reason FROM sessions WHERE id = $1`, res.Session.SessionId).Scan(&reason); err != nil || reason != nil {
		t.Errorf("refresh after rotation ended the session: %v %v", reason, err)
	}
	h.login(f, idpA, "alice", "")
	h.assertNoSecrets("logs", h.logs.String(), f.secrets())

	for _, c := range []string{"nope/x", "sessions/not-a-uuid", "sessions/", "login_transactions/abc", "identity_providers"} {
		if _, err := rw.RewrapSealed(ctx, contracts.RewrapRequest{Target: "k2", After: c, Batch: 1}); !errors.Is(err, errBadCursor) {
			t.Errorf("cursor %q: %v, want errBadCursor", c, err)
		}
	}
}

// TestRewrapConcurrentChange covers FR-CRT-04 optimistic locking: when the
// row changed between read and update (the update matches 0 rows), the
// concurrent value wins, nothing is counted and nothing fails; a database
// error fails the whole call instead of landing in Failed.
func TestRewrapConcurrentChange(t *testing.T) {
	h := newHarness(t, nil)
	f := newFakeIdP(t, "zeroray-portal", "test-client-secret-cc", h.clock.Now)
	h.seedIdP(idpA, f, providerKeycloak)
	ctx := context.Background()
	r := h.s.SealedRewrapper().(*rewrapper)
	tbl := r.tables()[0]
	rows, err := tbl.load(ctx, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	if err := h.kp.AddKey("k2", bytes.Repeat([]byte{6}, 32)); err != nil {
		t.Fatal(err)
	}
	if err := h.kp.Rotate("k2"); err != nil {
		t.Fatal(err)
	}
	// An administrator sets a new secret after the row was read.
	fresh, err := h.s.sealSecret(ctx, "identity_providers", idpA, "client_secret", "rotated-by-admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Exec(ctx, `UPDATE identity_providers SET client_secret_sealed = $2 WHERE id = $1`, idpA, fresh); err != nil {
		t.Fatal(err)
	}
	done, failed, err := r.rewrapOne(ctx, tbl, rows[0], rows[0].values[0], "k2")
	if done || failed || err != nil {
		t.Fatalf("stale update: done %v failed %v err %v", done, failed, err)
	}
	var got []byte
	if err := h.db.QueryRow(ctx, `SELECT client_secret_sealed FROM identity_providers WHERE id = $1`, idpA).Scan(&got); err != nil || !bytes.Equal(got, fresh) {
		t.Errorf("concurrent value overwritten (%v)", err)
	}

	// A database failure is a whole-call error.
	h.db.Close()
	if _, err := r.RewrapSealed(ctx, contracts.RewrapRequest{Target: "k2", Batch: 10}); err == nil {
		t.Error("database failure did not fail the call")
	}
}

// corruptSealed is a well-formed envelope header naming an unknown master
// key, followed by junk.
func corruptSealed() []byte {
	b := []byte{1, 7}
	b = append(b, "missing"...)
	b = append(b, 0, 4, 1, 2, 3, 4)
	return append(b, bytes.Repeat([]byte{9}, 40)...)
}

// TestRewrapValueError covers FR-CRT-04 error classes with the envelope's
// real errors: a value under a master key the provider does not have and a
// value that cannot be opened fail only that value; a target that is not
// the current key fails the whole call.
func TestRewrapValueError(t *testing.T) {
	ctx := context.Background()
	newEnv := func(id string, b byte) *envelope.Envelope {
		t.Helper()
		kp, err := envelope.NewSoftwareProvider(id, bytes.Repeat([]byte{b}, 32))
		if err != nil {
			t.Fatal(err)
		}
		env, err := envelope.New(kp)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	env1, env2 := newEnv("k1", 1), newEnv("k2", 2)
	aad := []byte("aad")
	sealed, err := env1.Seal(ctx, []byte("secret"), aad)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = env2.Reseal(ctx, sealed, aad, "k2")
	if !errors.Is(err, envelope.ErrUnknownKey) || !valueError(err) {
		t.Errorf("unknown key: err %v, valueError %v, want ErrUnknownKey and true", err, valueError(err))
	}
	_, _, err = env2.Reseal(ctx, sealed[:3], aad, "k2")
	if !errors.Is(err, envelope.ErrDecrypt) || !valueError(err) {
		t.Errorf("malformed value: err %v, valueError %v, want ErrDecrypt and true", err, valueError(err))
	}
	_, _, err = env2.Reseal(ctx, sealed, aad, "k3")
	if !errors.Is(err, envelope.ErrNotTargetKey) || valueError(err) {
		t.Errorf("wrong target: err %v, valueError %v, want ErrNotTargetKey and false", err, valueError(err))
	}
}
