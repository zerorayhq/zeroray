package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/observability"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
)

// databaseCheck is the readiness check "database" (api/spec/observability.md
// section 2.2): PostgreSQL answers and every migration this binary knows is
// applied. Once all are applied the check only pings, because migrations
// are forward-only; versions newer than the binary's (a newer replica of a
// rolling upgrade) do not fail it. Without known migrations it only pings.
func databaseCheck(pool *pgxpool.Pool, known []migrate.Migration) func(context.Context) error {
	var applied atomic.Bool
	applied.Store(len(known) == 0)
	return func(ctx context.Context) error {
		if err := pool.Ping(ctx); err != nil {
			return err
		}
		if applied.Load() {
			return nil
		}
		rows, err := pool.Query(ctx, `SELECT version FROM schema_migrations`)
		if err != nil {
			return fmt.Errorf("schema migrations: %w", err)
		}
		have := map[int]bool{}
		for rows.Next() {
			var v int
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return fmt.Errorf("schema migrations: %w", err)
			}
			have[v] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("schema migrations: %w", err)
		}
		missing := 0
		for _, m := range known {
			if !have[m.Seq] {
				missing++
			}
		}
		if missing > 0 {
			return fmt.Errorf("%d of %d schema migrations not applied", missing, len(known))
		}
		applied.Store(true)
		return nil
	}
}

// certExpiryInterval is how often trackCertExpiry asks for the edge link
// certificate, which also renews a certificate from WS11 that is due.
var certExpiryInterval = time.Minute

// observeCertExpiry wraps the edge link's certificate source so that every
// certificate the control plane presents sets
// zeroray_controlplane_certificate_expiry_timestamp_seconds
// (api/spec/observability.md section 3.4).
func observeCertExpiry(g prometheus.Gauge, getCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error)) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		c, err := getCert(cri)
		if err == nil {
			setCertExpiry(g, c)
		}
		return c, err
	}
}

func setCertExpiry(g prometheus.Gauge, c *tls.Certificate) {
	leaf := c.Leaf
	if leaf == nil && len(c.Certificate) > 0 {
		var err error
		if leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return
		}
	}
	if leaf != nil {
		g.Set(float64(leaf.NotAfter.Unix()))
	}
}

// trackCertExpiry keeps the certificate expiry gauge current without
// waiting for a handshake: it asks getCert (wrapped by observeCertExpiry)
// now and every certExpiryInterval until ctx ends. A request without
// handshake carries no CertificateRequestInfo.
func trackCertExpiry(ctx context.Context, getCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error)) {
	t := time.NewTicker(certExpiryInterval)
	defer t.Stop()
	for {
		_, _ = getCert(nil)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// auditDenials is the dashboard's source of recent denials
// (observability.Options.Denials, FR-ADM-04): the newest access.deny events
// of WS9's audit store about an application, read through the Admin API
// handler so the query and its filters stay WS9's.
type auditDenials struct {
	store *audit.Store
}

var _ observability.DenialSource = auditDenials{}

// RecentDenials implements observability.DenialSource.
func (a auditDenials) RecentDenials(ctx context.Context, limit int) ([]observability.Denial, error) {
	class := adminapi.ListAuditEventsParamsClass(audit.ClassAccess)
	action := "deny"
	// Denials by the ray or without an application are skipped, so
	// ask for more than limit.
	n := min(limit*4, 100)
	resp, err := a.store.ListAuditEvents(ctx, adminapi.ListAuditEventsRequestObject{Params: adminapi.ListAuditEventsParams{Class: &class, Action: &action, Limit: &n}})
	if err != nil {
		return nil, err
	}
	rec := &bufferWriter{code: http.StatusOK, header: http.Header{}}
	if err := resp.VisitListAuditEventsResponse(rec); err != nil {
		return nil, err
	}
	if rec.code != http.StatusOK {
		return nil, fmt.Errorf("recent denials: audit list answered %d", rec.code)
	}
	var page struct {
		Items []struct {
			ID      uuid.UUID `json:"id"`
			Time    time.Time `json:"time"`
			Outcome string    `json:"outcome"`
			Actor   struct {
				Type string `json:"type"`
				ID   string `json:"id"`
				Name string `json:"name"`
				IDP  string `json:"idp"`
			} `json:"actor"`
			Target *struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"target"`
			Details struct {
				Reason string `json:"reason"`
			} `json:"details"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.body.Bytes(), &page); err != nil {
		return nil, fmt.Errorf("recent denials: %w", err)
	}
	out := make([]observability.Denial, 0, limit)
	for _, ev := range page.Items {
		if len(out) == limit {
			break
		}
		if ev.Target == nil || ev.Target.Type != "application" || ev.Details.Reason == "" {
			continue
		}
		app, err := uuid.Parse(ev.Target.ID)
		if err != nil {
			continue
		}
		d := observability.Denial{ApplicationId: app, Reason: ev.Details.Reason, Time: ev.Time}
		id := ev.ID
		d.AuditEventId = &id
		if ev.Actor.Type == "user" {
			user, uerr := uuid.Parse(ev.Actor.ID)
			idp, ierr := uuid.Parse(ev.Actor.IDP)
			if uerr == nil && ierr == nil {
				ref := &adminapi.UserRef{Id: user, IdpId: idp}
				if ev.Actor.Name != "" {
					name := ev.Actor.Name
					ref.DisplayName = &name
				}
				d.User = ref
			}
		}
		out = append(out, d)
	}
	return out, nil
}

// bufferWriter is the http.ResponseWriter that takes the body of WS9's
// Admin API response in auditDenials.
type bufferWriter struct {
	code   int
	header http.Header
	body   bytes.Buffer
}

func (w *bufferWriter) Header() http.Header         { return w.header }
func (w *bufferWriter) Write(b []byte) (int, error) { return w.body.Write(b) }
func (w *bufferWriter) WriteHeader(code int)        { w.code = code }
