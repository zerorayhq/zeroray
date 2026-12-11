package pki

import (
	"context"
	"crypto"
	"sync"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// TestBootstrapConcurrentReplicas_NFR_HA_02: control plane replicas that
// start together for the first time against one database and one token
// (the network HSM mode of ADR-0082) create the component CA and the first
// signer key exactly once. Each replica runs Bootstrap at the same moment;
// the advisory locks of ensureCA and RotateSignerIfDue serialize creation
// and re-check under the lock, so the database holds one CA and one signer
// and the token holds exactly their two keys, with no orphan from a losing
// replica (ADR-0014, ADR-0047).
func TestBootstrapConcurrentReplicas_NFR_HA_02(t *testing.T) {
	db := testDB(t)
	keys := NewMemoryKeyStore() // the shared token
	// A slow key generation, like a network HSM's, widens the window between
	// a replica's "no CA yet" check and its insert, so a missing lock or
	// re-check shows up in every run rather than now and then.
	slow := slowKeyStore{MemoryKeyStore: keys, delay: 100 * time.Millisecond}
	kp, err := envelope.NewRandomSoftwareProvider("test-master")
	if err != nil {
		t.Fatal(err)
	}
	en, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	audit := newAuditRecorder(t)
	clk := &clock{t: time.Now().UTC().Truncate(time.Second)}
	const replicas = 6
	services := make([]*Service, replicas)
	for i := range services {
		s, err := New(Config{TunnelEndpoints: []string{"tunnel.access.example.com:443"}, AllowSoftwareKeys: true},
			Deps{DB: db, Keys: slow, Envelope: en, Audit: audit, Notifier: &notifyRecorder{}, Rays: &groups{}, Now: clk.Now})
		if err != nil {
			t.Fatal(err)
		}
		services[i] = s
	}
	start := make(chan struct{})
	errs := make([]error, replicas)
	var wg sync.WaitGroup
	for i, s := range services {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = s.Bootstrap(ctx)
		}()
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("replica %d: Bootstrap: %v", i, err)
		}
	}
	count := func(kind string) int {
		t.Helper()
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM ca_state WHERE kind = $1`, kind).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count("component_ca"); n != 1 {
		t.Errorf("%d component CAs after concurrent first starts, want 1", n)
	}
	if n := count("signer"); n != 1 {
		t.Errorf("%d signer keys after concurrent first starts, want 1", n)
	}
	if labels := keys.Labels(); len(labels) != 2 {
		t.Errorf("token holds %d keys %v, want the CA key and the signer key", len(labels), labels)
	}
	if n := len(audit.find("key_rotate", "success")); n != 2 {
		t.Errorf("%d key_rotate audit events, want 2 (CA and signer)", n)
	}
	// Every replica signs with the same CA and the same signer key.
	var want []byte
	for i, s := range services {
		ca, err := s.currentCA(ctx)
		if err != nil {
			t.Fatalf("replica %d: current CA: %v", i, err)
		}
		if want == nil {
			want = ca.cert.Raw
		} else if string(ca.cert.Raw) != string(want) {
			t.Errorf("replica %d uses another CA", i)
		}
		if _, _, err := s.activeSigner(ctx); err != nil {
			t.Errorf("replica %d: active signer: %v", i, err)
		}
	}
}

// slowKeyStore delays Generate.
type slowKeyStore struct {
	*MemoryKeyStore
	delay time.Duration
}

func (s slowKeyStore) Generate(ctx context.Context, label string, alg KeyAlgorithm) (crypto.Signer, error) {
	time.Sleep(s.delay)
	return s.MemoryKeyStore.Generate(ctx, label, alg)
}
