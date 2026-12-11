//go:build pkcs11

package main

import (
	"context"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// TestConcurrentFirstStartMasterKey_NFR_HA_02: control plane replicas that
// start for the first time together against one database and one token (the
// network HSM mode of ADR-0082) create the master key exactly once. Each
// replica runs openMasterKey at the same moment, before the schema exists;
// the advisory lock masterKeyLock serializes them and the replicas after the
// first find its key in the token instead of generating another one
// (ADR-0025). A second key under the same label would make every later start
// fail ("found 2 AES keys"), and replicas that each wrapped under their own
// key could not read each other's values. Run with make test-pkcs11.
//
// One round catches a missing lock only now and then, so the test runs
// several rounds, each with a new key label (and so a new first start).
func TestConcurrentFirstStartMasterKey_NFR_HA_02(t *testing.T) {
	module, token, pin := os.Getenv("ZERORAY_TEST_PKCS11_MODULE"), os.Getenv("ZERORAY_TEST_PKCS11_TOKEN_LABEL"), os.Getenv("ZERORAY_TEST_PKCS11_PIN")
	if module == "" || token == "" || pin == "" {
		t.Skip("ZERORAY_TEST_PKCS11_* not set; skipping SoftHSM2 test")
	}
	dbURL := pgtest.Start(t)
	const rounds = 10
	for round := range rounds {
		pcfg := envelope.PKCS11Config{
			ModulePath: module,
			TokenLabel: token,
			PIN:        pin,
			// A label no other test creates: the replicas must create it.
			KeyLabel: "controlplane-test-ha-master-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		}
		cfg := defaultConfig()
		cfg.Database.URL = dbURL
		cfg.KeyProvider = KeyProvider{Type: "pkcs11", PKCS11: pcfg}
		if !concurrentFirstStart(t, round, cfg, pcfg) {
			return
		}
	}
}

// concurrentFirstStart runs one round; false when it failed.
func concurrentFirstStart(t *testing.T, round int, cfg *Config, pcfg envelope.PKCS11Config) bool {
	t.Helper()
	ctx := context.Background()
	const replicas = 6
	envs := make([]*envelope.Envelope, replicas)
	errs := make([]error, replicas)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range replicas {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			e, kp, err := openMasterKey(ctx, cfg)
			if err != nil {
				errs[i] = err
				return
			}
			t.Cleanup(func() { _ = kp.Close() })
			envs[i] = e
		}()
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("round %d, replica %d: open master key: %v", round, i, err)
			return false
		}
	}

	// Exactly one key carries the label: opening it without creation fails
	// on zero keys and on more than one.
	p, err := envelope.NewPKCS11Provider(pcfg)
	if err != nil {
		t.Errorf("round %d: master key after concurrent first starts: %v", round, err)
		return false
	}
	_ = p.Close()

	// What one replica seals, every other replica opens.
	sealed, err := envs[0].Seal(ctx, []byte("shared secret"), []byte("ha-test"))
	if err != nil {
		t.Fatal(err)
	}
	ok := true
	for i, e := range envs[1:] {
		got, err := e.Open(ctx, sealed, []byte("ha-test"))
		if err != nil || string(got) != "shared secret" {
			t.Errorf("round %d: replica %d cannot open replica 0's value: %v", round, i+1, err)
			ok = false
		}
	}
	return ok
}
