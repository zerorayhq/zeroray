package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"sync"
	"time"
)

// Timing of the client CA cache of the management listener (ADR-0041).
var (
	// webhookClientCATTL is how often the listener rereads the client CAs
	// of the webhook endpoints that use mutual TLS; a variable so that
	// tests can shorten it.
	webhookClientCATTL = 30 * time.Second
	// webhookClientCATimeout bounds one read.
	webhookClientCATimeout = 10 * time.Second
)

// webhookClientCAs caches the union of the client CAs of the webhook
// endpoints that use mutual TLS, for the management listener (ADR-0041
// decision 2). A handshake only reads the cache, so a slow or unavailable
// database never delays the admin UI, the Admin API or the verdict API;
// run rereads the CAs at startup and then every ttl, and keeps the last
// good ones while they cannot be read. An endpoint change therefore
// reaches the listener within ttl plus one read (40 seconds) without a
// restart. Until the first read succeeds the listener requests no client
// certificate, so a mutual TLS push answers 401 and nothing else changes.
// The verdict handler checks each push against the CA of the endpoint it
// names, so a CA that lingers in the union for up to 40 seconds after its
// endpoint changed authenticates nothing.
type webhookClientCAs struct {
	read   func(context.Context) (*x509.CertPool, error)
	ttl    time.Duration
	logger *slog.Logger

	mu   sync.Mutex
	pool *x509.CertPool
}

// current returns the cached union; nil means no endpoint uses mutual TLS
// or nothing was read yet.
func (w *webhookClientCAs) current() *x509.CertPool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.pool
}

// refresh reads the client CAs and replaces the cached ones on success.
func (w *webhookClientCAs) refresh(ctx context.Context) error {
	pool, err := w.read(ctx)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pool = pool
	return nil
}

// run reads the client CAs now and then every ttl until ctx ends.
func (w *webhookClientCAs) run(ctx context.Context) {
	t := time.NewTicker(w.ttl)
	defer t.Stop()
	for {
		rctx, cancel := context.WithTimeout(ctx, webhookClientCATimeout)
		if err := w.refresh(rctx); err != nil && ctx.Err() == nil && w.logger != nil {
			w.logger.WarnContext(ctx, "webhook client CAs not readable; the management listener keeps the last ones", "error", err)
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// managementTLS adds the optional client certificate of the verdict API to
// the management listener's TLS configuration (ADR-0041 decision 2): while
// some webhook endpoint uses mutual TLS, a handshake requests a client
// certificate with tls.VerifyClientCertIfGiven against the cached union of
// their client CAs. Clients without a certificate, such as administrators'
// browsers, connect as before. Without the policy engine (cas nil) base is
// returned unchanged.
func managementTLS(base *tls.Config, cas *webhookClientCAs) *tls.Config {
	if base == nil || cas == nil {
		return base
	}
	cfg := base.Clone()
	cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		pool := cas.current()
		if pool == nil {
			return nil, nil // cfg as is: no client certificate requested
		}
		c := base.Clone()
		c.ClientAuth = tls.VerifyClientCertIfGiven
		c.ClientCAs = pool
		return c, nil
	}
	return cfg
}
