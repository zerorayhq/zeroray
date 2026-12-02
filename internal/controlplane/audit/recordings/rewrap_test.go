package recordings

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// testMasterKey derives a TEST-ONLY master key from a label.
func testMasterKey(label string) []byte {
	k := sha256.Sum256([]byte("zeroray TEST-ONLY master key " + label))
	return k[:]
}

// TestRewrapper_FR_CRT_04 covers the master key rotation hook for the
// recording keys (#131, contracts.SealedRewrapper): batches with a cursor,
// the same plaintext under the target key, idempotent passes, per-row
// failures, ErrNotTargetKey before the provider switched, and Remaining.
func TestRewrapper_FR_CRT_04(t *testing.T) {
	c := startCluster(t)
	kp, err := envelope.NewSoftwareProvider("mk-1", testMasterKey("mk-1"))
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	e := c.newEnvKeys(t, env)
	ids := make([]string, 5)
	keys := map[string][]byte{}
	for i := range ids {
		ids[i] = uuid.Must(uuid.NewV7()).String()
		key := bytes.Repeat([]byte{byte(i + 1)}, 32)
		keys[ids[i]] = e.open(t, ids[i], key)
		if !bytes.Equal(keys[ids[i]], key) {
			t.Fatalf("open %d returned another key", i)
		}
	}
	// One row cannot be opened: its sealed key is bound to another recording.
	broken := ids[2]
	if _, err := e.owner.Exec(t.Context(), `UPDATE recordings SET wrapped_key = (SELECT wrapped_key FROM recordings WHERE id = $2) WHERE id = $1`,
		broken, ids[3]); err != nil {
		t.Fatal(err)
	}
	rw, err := e.svc.Rewrapper()
	if err != nil {
		t.Fatal(err)
	}
	if rw.Name() != "ws9/recordings" {
		t.Fatalf("name %q", rw.Name())
	}
	if err := kp.AddKey("mk-2", testMasterKey("mk-2")); err != nil {
		t.Fatal(err)
	}
	// Before this replica's provider switched, the call refuses as a whole.
	if _, err := rw.RewrapSealed(t.Context(), contracts.RewrapRequest{Target: "mk-2", Batch: 2}); !errors.Is(err, envelope.ErrNotTargetKey) {
		t.Fatalf("before switch: %v", err)
	}
	if err := kp.Rotate("mk-2"); err != nil {
		t.Fatal(err)
	}
	pass := func() (rewrapped int, failed []string, last contracts.RewrapResult) {
		t.Helper()
		after := ""
		for n := 0; ; n++ {
			if n > 10 {
				t.Fatal("pass does not end")
			}
			res, err := rw.RewrapSealed(t.Context(), contracts.RewrapRequest{Target: "mk-2", After: after, Batch: 2})
			if err != nil {
				t.Fatal(err)
			}
			rewrapped += res.Rewrapped
			failed = append(failed, res.Failed...)
			if res.Next == "" {
				return rewrapped, failed, res
			}
			after = res.Next
		}
	}
	n, failed, last := pass()
	if n != 4 || !slices.Equal(failed, []string{"recordings/" + broken + "/wrapped_key"}) || last.Remaining != 1 {
		t.Fatalf("first pass: rewrapped %d, failed %v, remaining %d", n, failed, last.Remaining)
	}
	for _, id := range ids {
		var wk []byte
		if err := e.owner.QueryRow(t.Context(), `SELECT wrapped_key FROM recordings WHERE id = $1`, id).Scan(&wk); err != nil {
			t.Fatal(err)
		}
		k, _ := envelope.KeyIDOf(wk)
		if id == broken {
			if k != "mk-1" {
				t.Fatalf("failed row changed to %s", k)
			}
			continue
		}
		got, err := env.Open(t.Context(), wk, wrapAD(uuid.MustParse(id)))
		if k != "mk-2" || err != nil || !bytes.Equal(got, keys[id]) {
			t.Fatalf("recording %s: key id %s, open %v", id, k, err)
		}
	}
	// A second pass is idempotent.
	n, failed, last = pass()
	if n != 0 || len(failed) != 1 || last.Remaining != 1 {
		t.Fatalf("second pass: rewrapped %d, failed %v, remaining %d", n, failed, last.Remaining)
	}
	// The re-wrapped key still opens with the service's envelope.
	if _, err := e.owner.Exec(t.Context(), `DELETE FROM recordings WHERE id = $1`, broken); err != nil {
		t.Fatal(err)
	}
	if _, _, last = pass(); last.Remaining != 0 {
		t.Fatalf("remaining after removing the broken row: %d", last.Remaining)
	}
	r, err := e.svc.get(t.Context(), ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if key, err := e.svc.d.Keys.Open(t.Context(), r.WrappedKey, wrapAD(uuid.MustParse(ids[0]))); err != nil || !bytes.Equal(key, keys[ids[0]]) {
		t.Fatalf("open after rotation: %v", err)
	}
	// The cursor is a row key; anything else is refused before any query.
	for _, after := range []string{"x", ids[0], "recordings/" + ids[0], "recordings/" + strings.ToUpper(ids[0]) + "/wrapped_key"} {
		if _, err := rw.RewrapSealed(t.Context(), contracts.RewrapRequest{Target: "mk-2", After: after, Batch: 1}); err == nil {
			t.Fatalf("bad cursor %q accepted", after)
		}
	}
	res, err := rw.RewrapSealed(t.Context(), contracts.RewrapRequest{Target: "mk-2", Batch: 1})
	if err != nil || res.Next != "recordings/"+ids[0]+"/wrapped_key" {
		t.Fatalf("cursor %q %v", res.Next, err)
	}

	// A truncated value whose header names the target is failed and still
	// counted as remaining, so Remaining always covers Failed.
	var wk []byte
	if err := e.owner.QueryRow(t.Context(), `SELECT wrapped_key FROM recordings WHERE id = $1`, ids[1]).Scan(&wk); err != nil {
		t.Fatal(err)
	}
	if _, err := e.owner.Exec(t.Context(), `UPDATE recordings SET wrapped_key = $2 WHERE id = $1`, ids[1], wk[:len(wk)-40]); err != nil {
		t.Fatal(err)
	}
	if _, failed, last = pass(); !slices.Equal(failed, []string{"recordings/" + ids[1] + "/wrapped_key"}) || last.Remaining != 1 {
		t.Fatalf("truncated value: failed %v, remaining %d", failed, last.Remaining)
	}
	for _, short := range [][]byte{{}, {1}, {1, 4, 'm', 'k'}, {2, 4, 'm', 'k', '-', '2', 0, 0}} {
		if _, err := e.owner.Exec(t.Context(), `UPDATE recordings SET wrapped_key = $2 WHERE id = $1`, ids[1], short); err != nil {
			t.Fatal(err)
		}
		if _, failed, last = pass(); len(failed) != 1 || last.Remaining != 1 {
			t.Fatalf("value %x: failed %v, remaining %d", short, failed, last.Remaining)
		}
	}
	if _, err := e.owner.Exec(t.Context(), `UPDATE recordings SET wrapped_key = $2 WHERE id = $1`, ids[1], wk); err != nil {
		t.Fatal(err)
	}

	// A value under a master key the provider does not have is a row
	// failure; the rows behind it are still re-wrapped.
	if _, err := e.owner.Exec(t.Context(), `UPDATE recordings SET wrapped_key = $2 WHERE id = $1`, ids[1], sealedUnder(t, "mk-9", ids[1])); err != nil {
		t.Fatal(err)
	}
	fresh := uuid.Must(uuid.NewV7()).String()
	keys[fresh] = e.open(t, fresh, bytes.Repeat([]byte{8}, 32)) // sealed under mk-2 already
	if _, err := e.owner.Exec(t.Context(), `UPDATE recordings SET wrapped_key = $2 WHERE id = $1`, ids[4], sealedUnder(t, "mk-1", ids[4])); err != nil {
		t.Fatal(err)
	}
	n, failed, last = pass()
	if n != 1 || !slices.Equal(failed, []string{"recordings/" + ids[1] + "/wrapped_key"}) || last.Remaining != 1 {
		t.Fatalf("unknown master key: rewrapped %d, failed %v, remaining %d", n, failed, last.Remaining)
	}
}

// sealedUnder seals a recording key under a separate provider's master key.
func sealedUnder(t *testing.T, keyID, id string) []byte {
	t.Helper()
	kp, err := envelope.NewSoftwareProvider(keyID, testMasterKey(keyID))
	if err != nil {
		t.Fatal(err)
	}
	env, _ := envelope.New(kp)
	out, err := env.Seal(t.Context(), bytes.Repeat([]byte{9}, 32), wrapAD(uuid.MustParse(id)))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// concurrentEdit replaces the stored value of one recording while its
// re-seal is in flight.
type concurrentEdit struct {
	KeyResealer
	do func()
}

func (c concurrentEdit) Reseal(ctx context.Context, sealed, ad []byte, target string) ([]byte, bool, error) {
	out, changed, err := c.KeyResealer.Reseal(ctx, sealed, ad, target)
	c.do()
	return out, changed, err
}

// TestRewrapperConcurrentEdit_FR_CRT_04: a value changed between the read
// and the update wins; the pass does not overwrite it and the next pass
// checks it again (contracts.SealedRewrapper optimistic locking).
func TestRewrapperConcurrentEdit_FR_CRT_04(t *testing.T) {
	c := startCluster(t)
	kp, err := envelope.NewSoftwareProvider("mk-1", testMasterKey("mk-1"))
	if err != nil {
		t.Fatal(err)
	}
	env, _ := envelope.New(kp)
	e := c.newEnvKeys(t, env)
	id := uuid.Must(uuid.NewV7()).String()
	e.open(t, id, bytes.Repeat([]byte{7}, 32))
	rw, err := e.svc.Rewrapper()
	if err != nil {
		t.Fatal(err)
	}
	_ = kp.AddKey("mk-2", testMasterKey("mk-2"))
	if err := kp.Rotate("mk-2"); err != nil {
		t.Fatal(err)
	}
	// The concurrent writer stores a value still under the old key.
	edited := sealedUnder(t, "mk-1", id)
	rw.reseal = concurrentEdit{KeyResealer: env, do: func() {
		if _, err := e.owner.Exec(t.Context(), `UPDATE recordings SET wrapped_key = $2 WHERE id = $1`, id, edited); err != nil {
			t.Error(err)
		}
	}}
	res, err := rw.RewrapSealed(t.Context(), contracts.RewrapRequest{Target: "mk-2", Batch: 10})
	if err != nil || res.Rewrapped != 0 || len(res.Failed) != 0 || res.Remaining != 1 {
		t.Fatalf("lost update: %+v %v", res, err)
	}
	var wk []byte
	_ = e.owner.QueryRow(t.Context(), `SELECT wrapped_key FROM recordings WHERE id = $1`, id).Scan(&wk)
	if !bytes.Equal(wk, edited) {
		t.Fatal("the concurrent edit was overwritten")
	}
	// The next pass moves the edited value.
	rw.reseal = env
	res, err = rw.RewrapSealed(t.Context(), contracts.RewrapRequest{Target: "mk-2", Batch: 10})
	if err != nil || res.Rewrapped != 1 || res.Remaining != 0 {
		t.Fatalf("next pass: %+v %v", res, err)
	}
	_ = e.owner.QueryRow(t.Context(), `SELECT wrapped_key FROM recordings WHERE id = $1`, id).Scan(&wk)
	if got, err := env.Open(t.Context(), wk, wrapAD(uuid.MustParse(id))); err != nil || !bytes.Equal(got, bytes.Repeat([]byte{9}, 32)) {
		t.Fatalf("edited value after re-wrap: %v", err)
	}
}

// failingResealer stands for a key provider that cannot be reached.
type failingResealer struct{}

func (failingResealer) Reseal(context.Context, []byte, []byte, string) ([]byte, bool, error) {
	return nil, false, errors.New("token unreachable")
}

// TestRewrapperProviderFailure_FR_CRT_04: a provider failure that is not a
// value that cannot be opened fails the whole call and changes nothing.
func TestRewrapperProviderFailure_FR_CRT_04(t *testing.T) {
	c := startCluster(t)
	kp, err := envelope.NewSoftwareProvider("mk-1", testMasterKey("mk-1"))
	if err != nil {
		t.Fatal(err)
	}
	env, _ := envelope.New(kp)
	e := c.newEnvKeys(t, env)
	id := uuid.Must(uuid.NewV7()).String()
	e.open(t, id, bytes.Repeat([]byte{5}, 32))
	var before []byte
	_ = e.owner.QueryRow(t.Context(), `SELECT wrapped_key FROM recordings WHERE id = $1`, id).Scan(&before)
	rw, err := e.svc.Rewrapper()
	if err != nil {
		t.Fatal(err)
	}
	rw.reseal = failingResealer{}
	res, err := rw.RewrapSealed(t.Context(), contracts.RewrapRequest{Target: "mk-2", Batch: 10})
	if err == nil || res.Rewrapped != 0 || len(res.Failed) != 0 || res.Next != "" {
		t.Fatalf("provider failure: %+v %v", res, err)
	}
	var after []byte
	_ = e.owner.QueryRow(t.Context(), `SELECT wrapped_key FROM recordings WHERE id = $1`, id).Scan(&after)
	if !bytes.Equal(before, after) {
		t.Fatal("value changed on a failed call")
	}
}
