package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/controlplane/policy"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// token holds the keys of the PKCS#11 token; every field is nil without a
// token.
type token struct {
	keys pki.KeyStore
	// masterKeys is the master key provider and destroyer the token key
	// store, which master key rotation drives (FR-CRT-04, ADR-0046).
	masterKeys pki.MasterKeyRing
	destroyer  pki.MasterKeyDestroyer
}

// newToken returns the token's keys: provider is the master key provider
// opened by openMasterKey and keys the token key store.
func newToken(provider envelope.KeyProvider, keys pki.KeyStore) token {
	t := token{keys: keys}
	if r, ok := provider.(pki.MasterKeyRing); ok {
		t.masterKeys = r
	}
	if d, ok := keys.(pki.MasterKeyDestroyer); ok {
		t.destroyer = d
	}
	return t
}

// sealedStore is one store of values sealed under the master key outside
// WS11 (whose own rewrappers the PKI service always includes), with the
// SealedRewrapper that moves it to a new master key, or nil while its
// workstream has none.
type sealedStore struct {
	name      string
	contents  string
	rewrapper contracts.SealedRewrapper
}

// sealedStores is the inventory of everything the control plane seals
// with its master key envelope outside WS11 (FR-CRT-04, NFR-SEC-04,
// ADR-0046). Every new use of the envelope in a plugged workstream must be
// listed here: retire-master-key refuses while any store has no
// rewrapper, because destroying an older key would lose its values. Tests
// replace it.
var sealedStores = func(d pluginDeps) []sealedStore {
	ws1 := sealedStore{name: "ws1/applications", contents: "application target credentials"}
	if d.store != nil && d.env != nil {
		ws1.rewrapper = adminapi.CredentialsRewrapper{Store: d.store, Envelope: d.env}
	}
	ws3 := sealedStore{name: "ws3/webhooks", contents: "webhook HMAC secrets"}
	if d.pool != nil {
		// nil while d.env is nil (#168).
		ws3.rewrapper = policy.NewSecretsRewrapper(&policy.PGStore{Pool: d.pool}, d.env)
	}
	return []sealedStore{
		ws1,
		{name: "ws2/identity", contents: "identity provider client secrets, session refresh tokens, login verifiers"},
		ws3,
		{name: "ws9/recordings", contents: "recording data keys"},
	}
}

// rewrappers are the SealedRewrappers of the inventory that WS11's master
// key rotation drives.
func rewrappers(d pluginDeps) []contracts.SealedRewrapper {
	var out []contracts.SealedRewrapper
	for _, s := range sealedStores(d) {
		if s.rewrapper != nil {
			out = append(out, s.rewrapper)
		}
	}
	return out
}

// uncoveredStores describes the stores of the inventory without a
// rewrapper: their values stay under older master keys after a rotation.
func uncoveredStores(stores []sealedStore) []string {
	var out []string
	for _, s := range stores {
		if s.rewrapper == nil {
			out = append(out, s.name+" ("+s.contents+")")
		}
	}
	return out
}

// masterKeyPoll is how often every replica follows a master key rotation;
// tests shorten it.
var masterKeyPoll = pki.DefaultMasterKeyPoll

// masterKeySwitchGrace is pki.Config.MasterKeySwitchGrace: zero means
// WS11's default of two polls. Tests shorten it.
var masterKeySwitchGrace time.Duration

// masterKeyRotation is the part of the PKI service the master key loop
// drives.
type masterKeyRotation interface {
	SyncMasterKey(ctx context.Context) (bool, error)
	RewrapMasterKeyIfDue(ctx context.Context) (pki.RewrapReport, error)
}

// masterKeyLoop runs on every replica (ADR-0046): it switches this
// replica's provider to the installation's current master key and, once
// the switch grace has passed, takes part in the re-wrap pass, which one
// replica at a time runs under WS11's advisory lock.
func masterKeyLoop(svc masterKeyRotation, logger *slog.Logger) func(context.Context) {
	return func(ctx context.Context) {
		t := time.NewTicker(masterKeyPoll)
		defer t.Stop()
		for {
			masterKeyRound(ctx, svc, logger)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}
}

func masterKeyRound(ctx context.Context, svc masterKeyRotation, logger *slog.Logger) {
	if switched, err := svc.SyncMasterKey(ctx); err != nil {
		if ctx.Err() == nil {
			logger.WarnContext(ctx, "follow the current master key", "error", err)
		}
		return
	} else if switched {
		logger.InfoContext(ctx, "switched to the current master key")
	}
	r, err := svc.RewrapMasterKeyIfDue(ctx)
	if err != nil {
		if ctx.Err() == nil {
			logger.WarnContext(ctx, "re-wrap sealed values under the current master key", "error", err)
		}
		return
	}
	if r.Ran {
		logger.InfoContext(ctx, "master key re-wrap pass", "target", r.Target, "rewrapped", r.Rewrapped,
			"remaining", r.Remaining, "failed", len(r.Failed), "finished", r.Finished)
	}
}
