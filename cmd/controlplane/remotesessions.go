package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/observability"
)

// Bounds of the active remote session count (ADR-0067).
const (
	// remoteLiveWindow is how recent an access.allow of WS3 for a
	// session and application must be for a remote channel on that pair
	// to count as open: a channel closes when its grant expires (IF-7,
	// api/spec/remote-channel.md section 3.2), every grant lives at most
	// 300 seconds (api/spec/access-grant.md section 2), and the allow
	// event is written before the grant takes effect (FR-AUD-01). The
	// remaining 60 seconds absorb the clock skew between control plane
	// replicas (30 seconds) and decision latency.
	remoteLiveWindow = 6 * time.Minute
	// remoteCountTTL is how long one count is served without a refresh,
	// the Admin UI's dashboard poll interval.
	remoteCountTTL = 30 * time.Second
	// remoteMaxStale is how long an older count is still served while a
	// refresh runs or after refreshes failed. Beyond it callers wait for
	// the refresh, so a failing audit store surfaces as an error.
	remoteMaxStale = 5 * remoteCountTTL
	// remoteRetryAfter is how long after a failed refresh no new one
	// starts; callers in that time share the failure.
	remoteRetryAfter = 5 * time.Second
	// remoteRefreshTimeout bounds one refresh, which runs detached from
	// the request that started it.
	remoteRefreshTimeout = 20 * time.Second
	// defaultSessionLifetime is the absolute session lifetime used when
	// the settings cannot be read (section 5.2, FR-IDN-06).
	defaultSessionLifetime = 10 * time.Hour
	// auditPageSize is the largest page of WS9's audit list.
	auditPageSize = 200
)

// auditLister is the part of WS9's audit store the count reads, the same
// Admin API handler auditDenials uses, so the queries stay WS9's.
type auditLister interface {
	ListAuditEvents(ctx context.Context, req adminapi.ListAuditEventsRequestObject) (adminapi.ListAuditEventsResponseObject, error)
}

// settingsGetter reads the system settings (contracts.SettingsReader).
type settingsGetter interface {
	GetSettings(ctx context.Context) (adminapi.Settings, error)
}

var _ auditLister = (*audit.Store)(nil)

// auditRemoteSessions is the dashboard's source of active remote sessions
// (observability.Options.Remote, FR-ADM-04, ADR-0067). It counts the IF-7
// channels of every data plane replica from IF-8 events in WS9's audit
// store: a channel is open when its access.session_start has no
// access.session_end with the same channel_id, it started within the
// absolute session lifetime, and its session and application still got
// an access.allow within remoteLiveWindow. A pair counts at most as many
// open channels as it has allows in that window, because every live
// channel holds its own grant. A crashed data plane writes no session_end;
// its channels stop renewing and drop out within remoteLiveWindow.
//
// The scan stays off the request path: a count younger than
// remoteCountTTL is served as is; an older one up to remoteMaxStale is
// served at once while a single background refresh runs. Only without a
// usable count does a caller wait, for the one refresh in flight, until
// it ends or the caller's own context does. A failed refresh is shared by
// every caller waiting on it and is not retried for remoteRetryAfter.
type auditRemoteSessions struct {
	store    auditLister
	settings settingsGetter // nil uses defaultSessionLifetime
	now      func() time.Time
	ttl      time.Duration

	mu       sync.Mutex
	countAt  time.Time // when the served count was taken
	count    int
	valid    bool
	inflight chan struct{} // closed when the refresh in flight ends
	failedAt time.Time     // end of the last failed refresh
	lastErr  error         // error of the last refresh, nil after a success
}

var _ observability.RemoteSessionCounter = (*auditRemoteSessions)(nil)

func newAuditRemoteSessions(store auditLister, settings settingsGetter) *auditRemoteSessions {
	return &auditRemoteSessions{store: store, settings: settings, now: time.Now, ttl: remoteCountTTL}
}

// ActiveRemoteSessions implements observability.RemoteSessionCounter.
func (a *auditRemoteSessions) ActiveRemoteSessions(ctx context.Context) (int, error) {
	a.mu.Lock()
	now := a.now()
	age := now.Sub(a.countAt)
	if a.valid && age >= 0 && age < a.ttl {
		n := a.count
		a.mu.Unlock()
		return n, nil
	}
	usable := a.valid && age >= 0 && age < remoteMaxStale
	if a.inflight == nil {
		if a.lastErr != nil && now.Sub(a.failedAt) >= 0 && now.Sub(a.failedAt) < remoteRetryAfter {
			n, err := a.count, a.lastErr
			a.mu.Unlock()
			if usable {
				return n, nil
			}
			return 0, err
		}
		a.startRefresh(ctx, now)
	}
	if usable {
		n := a.count
		a.mu.Unlock()
		return n, nil
	}
	done := a.inflight
	a.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lastErr != nil {
		return 0, a.lastErr
	}
	return a.count, nil
}

// startRefresh runs one count in the background; a.mu is held.
func (a *auditRemoteSessions) startRefresh(ctx context.Context, now time.Time) {
	done := make(chan struct{})
	a.inflight = done
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), remoteRefreshTimeout)
	go func() {
		defer cancel()
		n, err := a.countOpen(rctx, now)
		a.mu.Lock()
		if err != nil {
			a.lastErr, a.failedAt = fmt.Errorf("active remote sessions: %w", err), a.now()
		} else {
			a.count, a.countAt, a.valid, a.lastErr = n, now, true, nil
		}
		a.inflight = nil
		a.mu.Unlock()
		close(done)
	}()
}

// remotePair is a portal session and an application.
type remotePair struct {
	session uuid.UUID
	app     string
}

// remoteEvent holds the members of an IF-8 event the count reads.
type remoteEvent struct {
	Outcome   string `json:"outcome"`
	Component string `json:"component"`
	SessionID string `json:"session_id"`
	Target    *struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"target"`
	Details struct {
		ChannelID string `json:"channel_id"`
	} `json:"details"`
}

// pair returns the session and application of a data plane channel event.
func (e remoteEvent) pair() (remotePair, bool) {
	if e.Component != "dataplane" || e.Target == nil || e.Target.Type != "application" || e.Target.ID == "" {
		return remotePair{}, false
	}
	s, err := uuid.Parse(e.SessionID)
	if err != nil {
		return remotePair{}, false
	}
	return remotePair{session: s, app: e.Target.ID}, true
}

// pairChannels collects the channels of one pair. Events without
// channel_id (optional in api/schema/audit-event.json) are only counted.
type pairChannels struct {
	channels  map[string]bool // channel_id -> ended
	anonStart int
	anonEnd   int
}

func (p *pairChannels) open() int {
	n := 0
	for _, ended := range p.channels {
		if !ended {
			n++
		}
	}
	return n + max(p.anonStart-p.anonEnd, 0)
}

func (a *auditRemoteSessions) lifetime(ctx context.Context) time.Duration {
	if a.settings == nil {
		return defaultSessionLifetime
	}
	st, err := a.settings.GetSettings(ctx)
	if err != nil || st.Session.AbsoluteLifetimeSeconds == nil || *st.Session.AbsoluteLifetimeSeconds <= 0 {
		return defaultSessionLifetime
	}
	return time.Duration(*st.Session.AbsoluteLifetimeSeconds) * time.Second
}

func (a *auditRemoteSessions) countOpen(ctx context.Context, now time.Time) (int, error) {
	from := now.Add(-a.lifetime(ctx) - remoteLiveWindow)
	pairs := map[remotePair]*pairChannels{}
	get := func(p remotePair) *pairChannels {
		pc := pairs[p]
		if pc == nil {
			pc = &pairChannels{channels: map[string]bool{}}
			pairs[p] = pc
		}
		return pc
	}
	// Starts first, then ends: an end listed for a channel whose start is
	// outside the window is ignored.
	err := a.each(ctx, adminapi.ListAuditEventsParams{Action: ptrTo("session_start"), From: &from}, func(e remoteEvent) {
		p, ok := e.pair()
		if !ok {
			return
		}
		pc := get(p)
		if e.Details.ChannelID == "" {
			pc.anonStart++
		} else if _, seen := pc.channels[e.Details.ChannelID]; !seen {
			pc.channels[e.Details.ChannelID] = false
		}
	})
	if err != nil {
		return 0, err
	}
	err = a.each(ctx, adminapi.ListAuditEventsParams{Action: ptrTo("session_end"), From: &from}, func(e remoteEvent) {
		p, ok := e.pair()
		if !ok {
			return
		}
		pc := pairs[p]
		if pc == nil {
			return
		}
		if e.Details.ChannelID == "" {
			pc.anonEnd++
		} else if _, seen := pc.channels[e.Details.ChannelID]; seen {
			pc.channels[e.Details.ChannelID] = true
		}
	})
	if err != nil {
		return 0, err
	}
	liveFrom := now.Add(-remoteLiveWindow)
	total := 0
	for p, pc := range pairs {
		open := pc.open()
		if open == 0 {
			continue
		}
		session, app, limit := p.session, p.app, min(open, auditPageSize)
		items, _, err := a.page(ctx, adminapi.ListAuditEventsParams{
			Action: ptrTo("allow"), SessionId: &session, TargetId: &app, From: &liveFrom, Limit: &limit,
		})
		if err != nil {
			return 0, err
		}
		allows := 0
		for _, e := range items {
			if e.Component == "controlplane" && e.Outcome == "success" {
				allows++
			}
		}
		total += min(open, allows)
	}
	return total, nil
}

// each calls fn for every access event matching params, newest first,
// following next_cursor.
func (a *auditRemoteSessions) each(ctx context.Context, params adminapi.ListAuditEventsParams, fn func(remoteEvent)) error {
	limit := auditPageSize
	params.Limit = &limit
	for {
		items, next, err := a.page(ctx, params)
		if err != nil {
			return err
		}
		for _, e := range items {
			fn(e)
		}
		if next == nil {
			return nil
		}
		params.Cursor = next
	}
}

// page reads one page of access events through WS9's Admin API handler.
func (a *auditRemoteSessions) page(ctx context.Context, params adminapi.ListAuditEventsParams) ([]remoteEvent, *string, error) {
	class := adminapi.ListAuditEventsParamsClass(audit.ClassAccess)
	params.Class = &class
	resp, err := a.store.ListAuditEvents(ctx, adminapi.ListAuditEventsRequestObject{Params: params})
	if err != nil {
		return nil, nil, err
	}
	rec := &bufferWriter{code: http.StatusOK, header: http.Header{}}
	if err := resp.VisitListAuditEventsResponse(rec); err != nil {
		return nil, nil, err
	}
	if rec.code != http.StatusOK {
		return nil, nil, fmt.Errorf("audit list answered %d", rec.code)
	}
	var body struct {
		Items      []remoteEvent `json:"items"`
		NextCursor *string       `json:"next_cursor"`
	}
	if err := json.Unmarshal(rec.body.Bytes(), &body); err != nil {
		return nil, nil, fmt.Errorf("audit list: %w", err)
	}
	return body.Items, body.NextCursor, nil
}

func ptrTo[T any](v T) *T { return &v }
