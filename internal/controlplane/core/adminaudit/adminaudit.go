// Package adminaudit builds the IF-8 admin audit events of the Admin API
// (FR-AUD-02) and forwards them from the WS1 outbox to the audit store
// (ADR-0016).
//
// Handlers append each event to the outbox in the transaction of the change
// it describes, so a change without its audit entry, or an audit entry
// without its change, cannot be committed. The forwarder job moves
// committed events to contracts.AuditSink (WS9), which deduplicates on the
// event ID, so a crash between Append and the outbox delete only causes a
// harmless retransmission.
package adminaudit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
)

// Redacted replaces secret values in details (IF-8).
const Redacted = "[redacted]"

// Actions of the admin class (api/schema/audit-event.json).
const (
	ActionCreate = "create"
	ActionUpdate = "update"
	ActionDelete = "delete"
	ActionInvoke = "invoke"
)

// Actor is the IF-8 actor.
type Actor struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	IdP  string `json:"idp,omitempty"`
}

// Source is the IF-8 source.
type Source struct {
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

// Target is the IF-8 target.
type Target struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// Event is an IF-8 audit event without prev_hash and hash, which only the
// audit store computes (FR-AUD-03).
type Event struct {
	ID        string         `json:"id"`
	Time      string         `json:"time"`
	Class     string         `json:"class"`
	Action    string         `json:"action"`
	Outcome   string         `json:"outcome"`
	Actor     Actor          `json:"actor"`
	Source    *Source        `json:"source,omitempty"`
	Target    *Target        `json:"target,omitempty"`
	RequestID string         `json:"request_id,omitempty"`
	Component string         `json:"component"`
	Details   map[string]any `json:"details"`
}

type sourceKey struct{}

// SourceMiddleware records the client address and user agent of each
// Admin API request for the audit source.
func SourceMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		src := &Source{UserAgent: truncate(r.UserAgent(), 1024)}
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			if ip := net.ParseIP(host); ip != nil {
				src.IP = ip.String()
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sourceKey{}, src)))
	})
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ActorFrom returns the audit actor of the authenticated principal, read
// with contracts.PrincipalFromContext; outside an authenticated Admin API
// request the actor is the control plane itself.
func ActorFrom(ctx context.Context) Actor {
	p, ok := contracts.PrincipalFromContext(ctx)
	if !ok {
		return Actor{Type: "system", ID: "controlplane"}
	}
	a := Actor{Type: "admin", ID: p.ID, Name: p.Name, IdP: p.IdpID}
	if p.Type == adminapi.PrincipalTypeApiToken {
		a.Type = "api_token"
	}
	return a
}

// New builds an admin event for a change of target. before and after are
// the API representations (which hold no secret values) or nil; extra adds
// details such as the names of replaced secrets.
func New(ctx context.Context, action string, target Target, before, after any, extra map[string]any) (Event, error) {
	details := map[string]any{}
	for k, v := range extra {
		details[k] = v
	}
	for k, v := range map[string]any{"before": before, "after": after} {
		if v == nil {
			continue
		}
		norm, err := normalize(v)
		if err != nil {
			return Event{}, err
		}
		details[k] = norm
	}
	ev := Event{
		ID:        store.NewID(),
		Time:      time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Class:     "admin",
		Action:    action,
		Outcome:   "success",
		Actor:     ActorFrom(ctx),
		Target:    &target,
		Component: "controlplane",
		Details:   details,
	}
	if src, ok := ctx.Value(sourceKey{}).(*Source); ok && (src.IP != "" || src.UserAgent != "") {
		ev.Source = src
	}
	if id := logging.RequestID(ctx); id != "" {
		ev.RequestID = id
	}
	return ev, nil
}

// normalize turns a value into plain JSON values with integers kept as
// integers (IF-8 forbids non-integer numbers) and drops etag and timestamp
// noise that the event carries elsewhere.
func normalize(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	if m, ok := out.(map[string]any); ok {
		delete(m, "etag")
		delete(m, "updated_at")
		delete(m, "created_at")
	}
	return out, checkNumbers(out)
}

func checkNumbers(v any) error {
	switch t := v.(type) {
	case json.Number:
		if strings.ContainsAny(string(t), ".eE") {
			return fmt.Errorf("adminaudit: non-integer number %s in details", t)
		}
	case map[string]any:
		for _, e := range t {
			if err := checkNumbers(e); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range t {
			if err := checkNumbers(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// Append marshals ev and writes it to the outbox in tx.
func Append(ctx context.Context, tx store.Querier, ev Event) error {
	js, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return store.AppendAudit(ctx, tx, ev.ID, js)
}

// Forwarder moves committed outbox events to the audit store.
type Forwarder struct {
	Store *store.Store
	Sink  contracts.AuditSink
	// Batch is the number of events per Append; zero means 100.
	Batch  int
	Logger *slog.Logger
	// Rejections, when set, recognizes a sink error that means the batch
	// was stored except for the returned events (event ID to reason),
	// which can never be stored. Those stay in the outbox, marked as
	// rejected, so they neither block later events nor get lost. It is
	// supplied by the composition root, since contracts.AuditSink defines
	// no such error.
	Rejections func(err error) (rejected map[string]string, ok bool)
}

// Forward drains the outbox. It runs as a singleton job.
func (f *Forwarder) Forward(ctx context.Context) error {
	batch := f.Batch
	if batch == 0 {
		batch = 100
	}
	for {
		events, err := store.PendingAudit(ctx, f.Store.Pool, batch)
		if err != nil || len(events) == 0 {
			return err
		}
		records := make([]*commonv1.AuditRecord, len(events))
		seqs := make([]int64, len(events))
		for i, e := range events {
			records[i] = &commonv1.AuditRecord{EventId: e.EventID, EventJson: e.EventJSON}
			seqs[i] = e.Seq
		}
		var rejected map[string]string
		if err := f.Sink.Append(ctx, records); err != nil {
			var ok bool
			if f.Rejections != nil {
				rejected, ok = f.Rejections(err)
			}
			if !ok {
				return fmt.Errorf("adminaudit: forward %d events: %w", len(records), err)
			}
		}
		if len(rejected) > 0 {
			ids := make([]string, 0, len(rejected))
			for id := range rejected {
				ids = append(ids, id)
			}
			if f.Logger != nil {
				f.Logger.ErrorContext(ctx, "audit store rejected outbox events; kept in the outbox as rejected", "event_ids", ids)
			}
			if err := store.RejectAudit(ctx, f.Store.Pool, rejected); err != nil {
				return err
			}
			kept := seqs[:0]
			for _, e := range events {
				if _, bad := rejected[e.EventID]; !bad {
					kept = append(kept, e.Seq)
				}
			}
			seqs = kept
		}
		if err := store.DeleteAudit(ctx, f.Store.Pool, seqs); err != nil {
			return err
		}
		if len(events) < batch {
			return nil
		}
	}
}
