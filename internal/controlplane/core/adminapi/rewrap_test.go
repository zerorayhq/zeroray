package adminapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// flakyProvider is a key provider whose token can become unreachable.
type flakyProvider struct {
	*envelope.SoftwareProvider
	down atomic.Bool
}

func (p *flakyProvider) Unwrap(ctx context.Context, keyID string, wrapped []byte) ([]byte, error) {
	if p.down.Load() {
		return nil, errors.New("envelope: PKCS#11 decrypt init: device removed")
	}
	return p.SoftwareProvider.Unwrap(ctx, keyID, wrapped)
}

// TestCredentialsRewrapper_FR_CRT_04 proves WS1's part of master key
// rotation (FR-CRT-04, NFR-SEC-04, #131): a batched pass moves every sealed
// application credentials value to the new key with the same plaintext and
// associated data, leaves the row version alone, skips values already under
// the target, reports a value it cannot open in Failed and in Remaining
// without stopping, refuses to run before the provider switched, and loses
// to a concurrent edit.
func TestCredentialsRewrapper_FR_CRT_04(t *testing.T) {
	ctx := context.Background()
	pool := coretest.StartDB(t)
	st := store.New(pool)
	soft, err := envelope.NewRandomSoftwareProvider("k1")
	if err != nil {
		t.Fatal(err)
	}
	kp := &flakyProvider{SoftwareProvider: soft}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	const group = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74"
	if _, err := store.InsertRayGroup(ctx, pool, store.RayGroup{ID: group, Name: "dc1"}); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 6)
	plain := map[string][]byte{}
	for i := range ids {
		ids[i] = fmt.Sprintf("0193a3e5-6c1e-7a40-9b6e-00000000000%d", i)
		app := store.Application{
			ID: ids[i], Name: fmt.Sprintf("app %d", i), Slug: fmt.Sprintf("app-%d", i), Protocol: "ssh",
			TargetHost: "host.internal.example.com", TargetPort: 22, RayGroupID: group, Enabled: true,
		}
		if i != 4 { // application 4 has no credentials
			plain[ids[i]] = []byte(fmt.Sprintf("credentials %d", i))
			if app.CredentialsSealed, err = env.Seal(ctx, plain[ids[i]], credentialsAAD(ids[i])); err != nil {
				t.Fatal(err)
			}
			app.PasswordSet = true
		}
		if _, err := store.InsertApplication(ctx, pool, app); err != nil {
			t.Fatal(err)
		}
	}
	// Application 5 holds a value under a master key the provider does not
	// have (destroyed): a row failure, not a whole-call error.
	otherKP, err := envelope.NewRandomSoftwareProvider("k0")
	if err != nil {
		t.Fatal(err)
	}
	otherEnv, err := envelope.New(otherKP)
	if err != nil {
		t.Fatal(err)
	}
	lost, err := otherEnv.Seal(ctx, []byte("lost"), credentialsAAD(ids[5]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE applications SET credentials_sealed = $1 WHERE id = $2`, lost, ids[5]); err != nil {
		t.Fatal(err)
	}
	// Application 3 holds a value sealed with another application's
	// associated data: it cannot be opened.
	if _, err := pool.Exec(ctx, `UPDATE applications SET credentials_sealed = (SELECT credentials_sealed FROM applications WHERE id = $1) WHERE id = $2`, ids[0], ids[3]); err != nil {
		t.Fatal(err)
	}
	version := func(id string) int64 {
		a, err := store.GetApplication(ctx, pool, id, false)
		if err != nil {
			t.Fatal(err)
		}
		return a.Version
	}
	before := version(ids[1])

	rw := CredentialsRewrapper{Store: st, Envelope: env}
	k2 := make([]byte, 32)
	_, _ = rand.Read(k2)
	if err := kp.AddKey("k2", k2); err != nil {
		t.Fatal(err)
	}
	// The provider has not switched yet: the whole call fails, nothing moves.
	if _, err := rw.RewrapSealed(ctx, contracts.RewrapRequest{Target: "k2", Batch: 2}); !errors.Is(err, envelope.ErrNotTargetKey) {
		t.Fatalf("before the switch: %v", err)
	}
	if err := kp.Rotate("k2"); err != nil {
		t.Fatal(err)
	}
	// Malformed cursors are refused before any query.
	for _, after := range []string{ids[0], "applications/not-a-uuid/credentials", "applications/" + ids[0], "rays/" + ids[0] + "/credentials"} {
		if _, err := rw.RewrapSealed(ctx, contracts.RewrapRequest{Target: "k2", After: after, Batch: 2}); err == nil || !strings.Contains(err.Error(), "not a RowKey") {
			t.Fatalf("cursor %q: %v", after, err)
		}
	}
	// An unreachable token fails the whole call instead of failing rows.
	kp.down.Store(true)
	if _, err := rw.RewrapSealed(ctx, contracts.RewrapRequest{Target: "k2", Batch: 2}); err == nil || strings.Contains(err.Error(), "not a RowKey") {
		t.Fatalf("token down: %v", err)
	}
	kp.down.Store(false)

	// A concurrent edit wins over a stale re-wrap.
	rows, err := store.ListSealedCredentials(ctx, pool, "", 1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("list: %v %v", rows, err)
	}
	if ok, err := store.ReplaceSealedCredentials(ctx, pool, rows[0].ApplicationID, []byte("stale"), rows[0].Sealed); err != nil || ok {
		t.Fatalf("stale replace: ok %v, err %v", ok, err)
	}

	pass := func() (rewrapped int, failed []string, last contracts.RewrapResult) {
		after := ""
		for calls := 0; ; calls++ {
			if calls > 10 {
				t.Fatal("pass does not end")
			}
			res, err := rw.RewrapSealed(ctx, contracts.RewrapRequest{Target: "k2", After: after, Batch: 2})
			if err != nil {
				t.Fatal(err)
			}
			rewrapped += res.Rewrapped
			failed = append(failed, res.Failed...)
			if res.Next == "" {
				return rewrapped, failed, res
			}
			if !strings.HasPrefix(res.Next, "applications/") || !strings.HasSuffix(res.Next, "/credentials") {
				t.Fatalf("Next %q is not a RowKey", res.Next)
			}
			after = res.Next // fed back unchanged
		}
	}
	n, failed, last := pass()
	wantFailed := "applications/" + ids[3] + "/credentials,applications/" + ids[5] + "/credentials"
	if n != 3 || strings.Join(failed, ",") != wantFailed || last.Remaining != 2 {
		t.Fatalf("first pass: rewrapped %d, failed %v, remaining %d", n, failed, last.Remaining)
	}
	for _, id := range ids[:3] {
		a, err := store.GetApplication(ctx, pool, id, false)
		if err != nil {
			t.Fatal(err)
		}
		if k, _ := envelope.KeyIDOf(a.CredentialsSealed); k != "k2" {
			t.Fatalf("%s still under %q", id, k)
		}
		got, err := env.Open(ctx, a.CredentialsSealed, credentialsAAD(id))
		if err != nil || !bytes.Equal(got, plain[id]) {
			t.Fatalf("%s after re-wrap: %q, %v", id, got, err)
		}
	}
	if v := version(ids[1]); v != before {
		t.Fatalf("row version changed from %d to %d", before, v)
	}
	// Idempotent: a second pass moves nothing and reports the same state.
	if n, failed, last := pass(); n != 0 || len(failed) != 2 || last.Remaining != 2 {
		t.Fatalf("second pass: rewrapped %d, failed %v, remaining %d", n, failed, last.Remaining)
	}
	// Once the bad values are replaced, nothing remains.
	if _, err := pool.Exec(ctx, `UPDATE applications SET credentials_sealed = NULL WHERE id = ANY($1::uuid[])`, []string{ids[3], ids[5]}); err != nil {
		t.Fatal(err)
	}
	if remaining, err := store.CountCredentialsNotUnder(ctx, pool, "k2"); err != nil || remaining != 0 {
		t.Fatalf("remaining %d, %v", remaining, err)
	}
	// Malformed and short values count as remaining, without a SQL error.
	for _, v := range [][]byte{{0x01}, {0x02, 0x00}, {0x01, 0xff, 'k'}} {
		if _, err := pool.Exec(ctx, `UPDATE applications SET credentials_sealed = $1 WHERE id = $2`, v, ids[3]); err != nil {
			t.Fatal(err)
		}
		if remaining, err := store.CountCredentialsNotUnder(ctx, pool, "k2"); err != nil || remaining != 1 {
			t.Fatalf("malformed %x: remaining %d, %v", v, remaining, err)
		}
	}
}
