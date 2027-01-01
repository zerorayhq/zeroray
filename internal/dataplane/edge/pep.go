package edge

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// PEP is the policy enforcement point of the data plane (sections 4.3,
// 5.4, 7.5, FR-POL-01): it authorizes a session for an application with
// AccessService.Authorize, caches the grant for at most its lifetime, renews
// it before expiry while the session uses the application, opens tunnel
// streams only with a valid grant, and closes the streams of a session when
// a revocation arrives or a renewal is denied. No byte reaches a tunnel
// without an allow decision.
type PEP struct {
	Access  edgev1.AccessServiceClient
	Auth    edgev1.AuthServiceClient
	Tunnels TunnelServer
	Logger  *slog.Logger
	// DegradedMax is how long established streams and pooled connections
	// survive an unrenewable grant while the control plane is unreachable
	// (NFR-HA-02); func so it follows EdgeSettings.
	DegradedMax func() time.Duration
	// Keys returns the IF-5 grant verification keys and ExpectedGroup the
	// local allow-list (enabled applications and their ray groups):
	// every grant from Authorize and RenewGrant is verified with them
	// before it is cached, and again before it is sent to a ray
	// (access-grant.md section 3, data plane use). Without them every
	// grant is refused.
	Keys          func() []grant.Key
	ExpectedGroup func(app string) (string, bool)
	// Lockout, when set, is told when the per-session decision limiter
	// starts refusing a session (section 8.3, audited). s is the session
	// of the cached grant, nil when the entry has none.
	Lockout func(ctx context.Context, rc *edgev1.RequestContext, s *edgev1.Session)
	// UserLockout, when set, is told when the per-user decision limiter
	// starts refusing a user (section 8.3, audited). s is the session whose
	// request was refused.
	UserLockout func(ctx context.Context, rc *edgev1.RequestContext, s *edgev1.Session)

	now func() time.Time
	// sleep overrides the timer of pause in tests.
	sleep func(ctx context.Context, d time.Duration) error
	// decisionTimeout overrides defaultDecisionTimeout in tests.
	decisionTimeout time.Duration
	// renewEvery overrides renewInterval in tests.
	renewEvery time.Duration

	// decisions limits control plane decisions per session, so a client
	// that keeps changing its context cannot flood the control plane
	// (section 8.3).
	decisions rateLimiter
	// users limits control plane decisions per user across all of the
	// user's sessions (section 8.3), so a user cannot multiply the
	// per-session allowance by opening sessions. Use userLimiter.
	users     rateLimiter
	usersInit sync.Once

	// reached is the clock time (Unix nanoseconds) of the last answer
	// from the control plane, decision or renewal: a degraded entry stops
	// skipping decision calls as soon as any entry reached it again.
	reached atomic.Int64
	// verifyGen changes whatever a cached grant verification depends on
	// besides time: the keys and allow-list of the configuration and the
	// revocations. Entries re-verify after a change.
	verifyGen atomic.Uint64

	mu      sync.Mutex
	entries map[entryKey]*grantEntry
	revs    revocationList
}

type entryKey struct {
	session [32]byte
	app     string
}

// ErrUnauthenticated means the session is unknown, ended or expired.
var ErrUnauthenticated = errors.New("edge: session not valid")

// Grant is an authorized session for one application: the cached grant,
// the session identity and a transport whose connections are tunnel streams
// carrying the grant.
type Grant struct {
	e *grantEntry
}

// Transport returns the HTTP transport of the grant.
func (g *Grant) Transport() http.RoundTripper { return g.e.transport }

// Session returns the session the grant belongs to.
func (g *Grant) Session() *edgev1.Session { return g.e.session }

// expiresAt is the expiry of the grant.
func (g *Grant) expiresAt() time.Time {
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	return g.e.grant.GetExpiresAt().AsTime()
}

type grantEntry struct {
	p         *PEP
	key       entryKey
	token     string // session secret, memory only
	app       *edgev1.Application
	session   *edgev1.Session
	transport *http.Transport

	inflight chan struct{} // capacity 1: one authorization at a time

	mu       sync.Mutex
	ready    bool
	grant    *edgev1.AccessGrant
	claims   *grant.Claims // verified claims of grant
	ctxHash  string        // ctx claim of the grant, checked against the request
	lastCtx  *edgev1.RequestContext
	lastUsed time.Time
	renewing bool
	closed   bool
	// degraded is set while the entry relies on its grant because the
	// control plane cannot be reached (NFR-HA-02); only then may the grant
	// be used past its expiry, up to degradedLimit.
	degraded bool
	// degradedRetry is set while the entry serves an expired grant in
	// degraded mode: until then the control plane is not asked again.
	// degradedSince is the last failure to reach the control plane; an
	// answer to any entry after it ends degraded use of this entry.
	degradedRetry time.Time
	degradedSince time.Time

	// verifiedGrant passed the shared verifier with verifyGen
	// verifiedGen; the result is reused until verifiedUntil (the grant's
	// expiry or an earlier key expiry), so a dial does not run an Ed25519
	// verification and the revocation scan under e.mu every time.
	verifiedGrant *edgev1.AccessGrant
	verifiedGen   uint64
	verifiedUntil time.Time

	// smu guards streams. It is never held while calling into the
	// transport, whose connection Close takes it.
	smu     sync.Mutex
	streams map[*trackedConn]struct{}
}

func (p *PEP) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// SessionKey is the SHA-256 of a session token, the form in which
// revocations name sessions (IF-2 Revocation.session_token_sha256).
func SessionKey(token string) [32]byte { return sha256.Sum256([]byte(token)) }

// contextHash is the IF-5 context hash of the request (access-grant.md
// section 2.1), the value a grant's ctx claim must carry to be used for
// this request. It is empty when the client IP is not a valid address; no
// grant matches it then.
func contextHash(rc *edgev1.RequestContext) string {
	h, err := grant.ContextHash(rc.GetClientIp(), rc.GetUserAgent())
	if err != nil {
		return ""
	}
	return h
}

// Authorize returns a valid grant for the session and application, calling
// GetSession and Authorize when no cached grant is usable. It returns a
// Denial on a deny decision, ErrUnauthenticated for an invalid session, and
// a gRPC status error when the control plane cannot decide.
//
// A grant refused only because a user or application scope revocation
// still covers its iat was issued inside the revocation window that follows
// an administrator change (access-grant.md section 3, ADR-0010: revoked_at
// is the commit time rounded up plus 2 seconds). Such a fresh grant "is
// simply authorized again": Authorize waits until the control plane issues
// grants with a later iat and asks once more, within scopeWindowBudget of
// the first refusal, instead of answering DENY_REASON_ERROR, which ends
// the user on a terminal error page (issue #439).
func (p *PEP) Authorize(ctx context.Context, token string, app *edgev1.Application, rc *edgev1.RequestContext) (*Grant, *edgev1.Denial, error) {
	var retryUntil time.Time // set at the first refusal
	for {
		g, denial, err := p.authorize(ctx, token, app, rc)
		w, ok := p.scopeWindowRetry(err, &retryUntil)
		if w == nil {
			return g, denial, err
		}
		if !ok {
			p.Logger.WarnContext(ctx, "grant refused", "application_id", app.GetApplicationId(), "error", err)
			return nil, &edgev1.Denial{Reason: edgev1.DenyReason_DENY_REASON_ERROR}, nil
		}
		p.Logger.InfoContext(ctx, "grant issued inside a revocation window; authorizing again",
			"application_id", app.GetApplicationId(), "reissue_at", w.reissueAt, "wait", w.wait)
		if err := p.pause(ctx, w.wait); err != nil {
			return nil, nil, status.FromContextError(err).Err()
		}
	}
}

// scopeWindowBudget bounds how long Authorize keeps asking again after a
// grant refused inside a scope revocation window, counted from the first
// refusal. The window ends at most about 4 seconds after the revocation
// reaches the data plane (revoked_at is at most 3 seconds after the
// commit, and a grant with a later iat comes one second after
// revoked_at); the rest is room for the clock difference between the data
// plane and the control plane.
const scopeWindowBudget = 6 * time.Second

// scopeWindowMargin is added to every wait for the end of a revocation
// window, so a control plane clock slightly behind the data plane's still
// issues a grant with an iat after revoked_at, and it is the shortest wait
// between two decisions of one request.
const scopeWindowMargin = 500 * time.Millisecond

// scopeWindowError is the checkGrant refusal of a grant that only user or
// application scope revocations cover. reissueAt is the time from which
// the control plane issues grants those scopes do not cover; wait is set
// by authorize when it hands the refusal to Authorize to ask again.
type scopeWindowError struct {
	reissueAt time.Time
	wait      time.Duration
}

func (e *scopeWindowError) Error() string {
	return "grant is revoked (issued inside a scope revocation window)"
}

// scopeWindowRetry returns err as a *scopeWindowError, nil when it is not
// one, with its wait set, and reports whether the window ends, with
// scopeWindowMargin, no later than *retryUntil. A zero *retryUntil is set
// to scopeWindowBudget from now: the budget starts at the first refusal.
func (p *PEP) scopeWindowRetry(err error, retryUntil *time.Time) (*scopeWindowError, bool) {
	var w *scopeWindowError
	if !errors.As(err, &w) {
		return nil, false
	}
	at := p.clock()
	if retryUntil.IsZero() {
		*retryUntil = at.Add(scopeWindowBudget)
	}
	w.wait = max(w.reissueAt.Sub(at), 0) + scopeWindowMargin
	return w, !at.Add(w.wait).After(*retryUntil)
}

// pause waits d or until ctx ends; tests replace it through sleep.
func (p *PEP) pause(ctx context.Context, d time.Duration) error {
	if p.sleep != nil {
		return p.sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// authorize is one attempt of Authorize. A grant refused inside a scope
// revocation window comes back as a *scopeWindowError for Authorize to
// decide whether to ask again.
func (p *PEP) authorize(ctx context.Context, token string, app *edgev1.Application, rc *edgev1.RequestContext) (*Grant, *edgev1.Denial, error) {
	key := entryKey{session: SessionKey(token), app: app.GetApplicationId()}
	ch := contextHash(rc)
	now := p.clock()

	e := p.entry(key, token, app, nil)

	// Only one authorization per entry runs at a time, but e.mu is never
	// held across calls to the control plane: revocation and renewal take
	// e.mu and must not wait for a slow decision (section 4.3 step 9).
	select {
	case e.inflight <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, status.FromContextError(ctx.Err()).Err()
	}
	defer func() { <-e.inflight }()

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		// Revoked while waiting; start over with a fresh entry.
		return p.authorize(ctx, token, app, rc)
	}
	if e.ready && e.ctxHash == ch && now.Before(e.grant.GetExpiresAt().AsTime()) {
		e.lastUsed, e.lastCtx = now, rc
		e.mu.Unlock()
		return &Grant{e: e}, nil, nil
	}
	if e.ready && e.ctxHash == ch && now.Before(e.degradedRetry) && e.usableLocked(now) {
		// Degraded mode (NFR-HA-02): the control plane was unreachable a
		// moment ago; serve the expired grant without asking again.
		e.lastUsed, e.lastCtx = now, rc
		e.mu.Unlock()
		return &Grant{e: e}, nil, nil
	}
	if e.ready && e.ctxHash != ch {
		// Client IP or user agent changed: drop the entry with its grant,
		// streams and transport, and re-authorize with a fresh entry
		// (section 7.5, section 8.4). The entry is replaced rather than
		// reset so that a request served under the old context, which
		// holds a Grant for this entry, can never dial with the grant
		// issued for the new one: its dial fails because the entry is
		// closed. An entry is therefore bound to one context for its whole
		// life; renewal keeps that context (checkGrant against ctxHash).
		p.Logger.InfoContext(ctx, "client context changed; re-authorizing", "session_id", e.session.GetSessionId(), "application_id", app.GetApplicationId())
		// The fresh entry keeps the session identity until its own
		// decision, for the lockout audit event (section 8.3).
		s := e.session
		p.dropLocked(e)
		e.mu.Unlock()
		p.entry(key, token, app, s)
		return p.authorize(ctx, token, app, rc)
	}
	e.mu.Unlock()

	var (
		g      *edgev1.AccessGrant
		gs     *edgev1.Session
		denial *edgev1.Denial
		err    error
	)
	ok, _, lockStart := p.decisions.take(string(key.session[:]), now, p.Lockout != nil)
	if lockStart && p.Lockout != nil {
		e.mu.Lock()
		s := e.session
		e.mu.Unlock()
		p.Lockout(ctx, rc, s)
	}
	if ok {
		g, gs, denial, err = p.decide(ctx, token, app, rc)
		if err == nil || !controlPlaneUnreachable(ctx, err) {
			p.markReached(p.clock())
		}
	} else {
		err = status.Error(codes.ResourceExhausted, "too many authorization requests for this session")
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		// Revoked during the decision; start over with a fresh entry.
		return p.authorize(ctx, token, app, rc)
	}
	defer e.mu.Unlock()
	switch {
	case errors.Is(err, ErrUnauthenticated):
		p.dropLocked(e)
		return nil, nil, err
	case err != nil && e.ready && e.ctxHash == ch && controlPlaneUnreachable(ctx, err) && now.Before(e.degradedLimit()):
		// Degraded mode (NFR-HA-02, ADR-0042 addendum): established
		// sessions keep their expired grant for up to the degraded-mode
		// limit while no decision can be obtained; sessions without a
		// grant fail closed below. A deliberate refusal (throttling,
		// denials, other errors) is never a reason to use a grant past its
		// expiry.
		if !e.degraded {
			p.Logger.WarnContext(ctx, "control plane unreachable; serving the cached grant in degraded mode",
				"session_id", e.session.GetSessionId(), "application_id", app.GetApplicationId(), "error", err)
		}
		e.degraded, e.degradedSince = true, now
		e.degradedRetry = now.Add(degradedRetryInterval)
		e.lastUsed, e.lastCtx = now, rc
		return &Grant{e: e}, nil, nil
	case err != nil:
		if !e.ready {
			// Nothing to keep: do not let failed attempts pile up.
			p.dropLocked(e)
		}
		return nil, nil, err
	case denial != nil:
		p.dropLocked(e)
		return nil, denial, nil
	}
	claims, err := p.checkGrant(g, app, gs, ch)
	if err != nil {
		p.dropLocked(e)
		if w := (*scopeWindowError)(nil); errors.As(err, &w) {
			return nil, nil, w
		}
		p.Logger.WarnContext(ctx, "grant refused", "application_id", app.GetApplicationId(), "grant_jti", g.GetJti(), "error", err)
		return nil, &edgev1.Denial{Reason: edgev1.DenyReason_DENY_REASON_ERROR}, nil
	}
	e.session, e.grant, e.claims, e.ctxHash, e.lastCtx, e.lastUsed, e.ready = gs, g, claims, ch, rc, now, true
	e.clearDegradedLocked()
	return &Grant{e: e}, nil, nil
}

// errUserRateLimited refuses a decision the per-user limiter does not
// allow; like the per-session refusal it is ResourceExhausted, never a
// reason for degraded mode.
var errUserRateLimited = status.Error(codes.ResourceExhausted, "too many authorization requests for this user")

// userLimiter returns the per-user decision limiter with its limits,
// userRateLimitPerSecond and userRateLimitBurst unless set before first use
// (tests lower them).
func (p *PEP) userLimiter() *rateLimiter {
	p.usersInit.Do(func() {
		if p.users.perSecond <= 0 || p.users.burst <= 0 {
			p.users.perSecond, p.users.burst = userRateLimitPerSecond, userRateLimitBurst
		}
	})
	return &p.users
}

// allowUser takes a token of the per-user decision limiter for the user of
// s (section 8.3) and calls UserLockout when the user's lockout starts. A
// session without a user ID is left to the per-session limiter.
func (p *PEP) allowUser(ctx context.Context, rc *edgev1.RequestContext, s *edgev1.Session) bool {
	uid := s.GetUser().GetUserId()
	if uid == "" {
		return true
	}
	ok, _, lockStart := p.userLimiter().take(uid, p.clock(), p.UserLockout != nil)
	if lockStart {
		p.UserLockout(ctx, rc, s)
	}
	return ok
}

// entry returns the cached entry for key, creating one when there is none.
// A created entry starts not ready, with session as the session identity
// known so far (nil when none is).
func (p *PEP) entry(key entryKey, token string, app *edgev1.Application, session *edgev1.Session) *grantEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.entries == nil {
		p.entries = map[entryKey]*grantEntry{}
	}
	e := p.entries[key]
	if e == nil {
		e = &grantEntry{p: p, key: key, token: token, app: app, session: session, inflight: make(chan struct{}, 1), streams: map[*trackedConn]struct{}{}}
		e.transport = p.newTransport(e)
		p.entries[key] = e
	}
	return e
}

// degradedRetryInterval is how long a degraded entry is served without
// asking the control plane again, so an outage does not turn every request
// into a failing decision call.
const degradedRetryInterval = 5 * time.Second

// controlPlaneUnreachable reports whether err from a control plane call
// made under ctx means no decision could be obtained (ADR-0042 addendum):
// Unavailable, whether from the transport (no edge link, a broken link) or
// answered by a control plane whose own dependencies are down, or the
// call's own timeout (DeadlineExceeded while the caller's ctx is still
// live). Deliberate refusals (ResourceExhausted throttling, denials, other
// errors) and the local per-session limiter do not count (access-grant.md
// section 2.3).
func controlPlaneUnreachable(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded:
		return true
	}
	return false
}

// markReached records an answer from the control plane at now.
func (p *PEP) markReached(now time.Time) {
	for {
		old := p.reached.Load()
		if old >= now.UnixNano() || p.reached.CompareAndSwap(old, now.UnixNano()) {
			return
		}
	}
}

// reachedSince reports whether the control plane answered at or after t.
func (p *PEP) reachedSince(t time.Time) bool {
	return p.reached.Load() >= t.UnixNano()
}

// clearDegradedLocked ends degraded mode for the entry. e.mu is held.
func (e *grantEntry) clearDegradedLocked() {
	e.degraded, e.degradedRetry, e.degradedSince = false, time.Time{}, time.Time{}
}

// usableLocked reports whether the entry's grant may be sent to a
// ray at now: before its expiry, or up to the degraded-mode limit
// while the control plane is unreachable (no answer to any entry since
// this entry last failed to reach it). e.mu is held.
func (e *grantEntry) usableLocked(now time.Time) bool {
	live := now.Before(e.grant.GetExpiresAt().AsTime())
	inWindow := e.degradedLocked() && now.Before(e.degradedLimit())
	if !live && !inWindow {
		return false
	}
	gen := e.p.verifyGen.Load()
	if live && e.verifiedGrant == e.grant && e.verifiedGen == gen && now.Before(e.verifiedUntil) {
		return true
	}
	// The shared verifier has the last word: keys rotated away, the
	// allow-list, revocations and the grace period of step 7.
	if _, err := e.p.verifyGrant(e.grant.GetToken(), now, func(*grant.Claims) bool { return e.degradedLocked() }); err != nil {
		e.verifiedGrant = nil
		return false
	}
	if live {
		// Only a live grant's result is reused: in degraded mode the
		// grace decision depends on the control plane's reachability.
		// The bound is the earlier of the grant's expiry and the end of
		// its signing key's validity, so the verifier's key window check
		// (steps 3 and 4) runs again once the key expires.
		// When the signing key cannot be identified the result is not
		// reused, so the key window is checked on every dial.
		until, found := e.grant.GetExpiresAt().AsTime(), false
		if kid := tokenKID(e.grant.GetToken()); kid != "" && e.p.Keys != nil {
			for _, k := range e.p.Keys() {
				if k.KID != kid {
					continue
				}
				found = true
				if !k.NotAfter.IsZero() && k.NotAfter.Before(until) {
					until = k.NotAfter
				}
			}
		}
		if found {
			e.verifiedGrant, e.verifiedGen, e.verifiedUntil = e.grant, gen, until
		}
	}
	return true
}

// tokenKID returns the key ID in the footer of a v4.public grant token,
// or "" when it cannot be read. It is used only after the shared verifier
// accepted the token.
func tokenKID(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 4 {
		return ""
	}
	footer, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return ""
	}
	var ft struct {
		KID string `json:"kid"`
	}
	if json.Unmarshal(footer, &ft) != nil {
		return ""
	}
	return ft.KID
}

// InvalidateVerifications makes every entry verify its grant again before
// the next dial: the configuration (keys, allow-list) or the revocations
// changed.
func (p *PEP) InvalidateVerifications() { p.verifyGen.Add(1) }

// degradedLocked reports whether the entry may rely on its grant past
// expiry: the control plane could not be reached at the entry's last
// attempt and has answered no entry since. e.mu is held.
func (e *grantEntry) degradedLocked() bool {
	return e.degraded && !e.p.reachedSince(e.degradedSince)
}

// degradedLimit is the end of degraded mode for the entry (NFR-HA-02,
// section 5.4, ADR-0042): the end of the grant's verified grace period,
// exp + dgr + 30 s, which degraded_mode_max may shorten but never extend.
// Before it, the shared verifier still decides. e.mu is held.
func (e *grantEntry) degradedLimit() time.Time {
	exp := e.grant.GetExpiresAt().AsTime()
	limit := exp.Add(grant.Skew)
	if e.claims != nil {
		limit = limit.Add(e.claims.DegradedGrace())
	}
	if e.p.DegradedMax != nil {
		if m := exp.Add(e.p.DegradedMax()); m.Before(limit) {
			limit = m
		}
	}
	return limit
}

// defaultDecisionTimeout bounds one GetSession plus Authorize round trip,
// so a stuck control plane call cannot hold a request forever.
const defaultDecisionTimeout = 15 * time.Second

// decide calls GetSession and Authorize without holding any PEP lock.
func (p *PEP) decide(ctx context.Context, token string, app *edgev1.Application, rc *edgev1.RequestContext) (*edgev1.AccessGrant, *edgev1.Session, *edgev1.Denial, error) {
	timeout := p.decisionTimeout
	if timeout <= 0 {
		timeout = defaultDecisionTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	gs, err := p.Auth.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: token, Context: rc, Touch: true})
	if err != nil {
		if status.Code(err) == codes.Unauthenticated {
			return nil, nil, nil, ErrUnauthenticated
		}
		return nil, nil, nil, err
	}
	if gs.GetContextChanged() {
		p.dropOtherGrants(ctx, SessionKey(token), app.GetApplicationId(), gs.GetSession())
	}
	// The per-user limit needs the user, which only GetSession names, so
	// it is checked after GetSession has touched the session: a refused
	// decision still counts as session activity. Checking first would take
	// a second control plane call (GetSession without touch), which the
	// limit is there to save; the request is the user's own activity, so
	// extending the idle timeout for it is correct anyway.
	if !p.allowUser(ctx, rc, gs.GetSession()) {
		return nil, nil, nil, errUserRateLimited
	}
	resp, err := p.Access.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: token, ApplicationId: app.GetApplicationId(), Context: rc})
	if err != nil {
		if status.Code(err) == codes.Unauthenticated {
			return nil, nil, nil, ErrUnauthenticated
		}
		return nil, nil, nil, err
	}
	g, denial := decisionOf(resp.GetDecision())
	return g, gs.GetSession(), denial, nil
}

// dropOtherGrants handles GetSessionResponse.context_changed (auth.proto,
// section 7.5): the client IP or user agent of the session differs from the
// context its grants were issued for, so the grants the data plane holds
// for the session's other applications and their streams are dropped; each
// is authorized again on its next request. The entry of app is being
// authorized by the caller and is left to it: Authorize only gets here
// with a request whose context matches that entry (a request from another
// context replaced the entry first), so its open streams stay open while
// its grant is replaced, because they come from the same context.
func (p *PEP) dropOtherGrants(ctx context.Context, session [32]byte, app string, s *edgev1.Session) {
	n := p.closeMatching(func(e *grantEntry) bool { return e.key.session == session && e.key.app != app })
	if n > 0 {
		p.Logger.InfoContext(ctx, "client context of the session changed; dropped its cached grants",
			"session_id", s.GetSessionId(), "grants", n)
	}
}

func decisionOf(d *edgev1.Decision) (*edgev1.AccessGrant, *edgev1.Denial) {
	switch o := d.GetOutcome().(type) {
	case *edgev1.Decision_Grant:
		return o.Grant, nil
	case *edgev1.Decision_Denial:
		return nil, o.Denial
	default:
		return nil, &edgev1.Denial{Reason: edgev1.DenyReason_DENY_REASON_ERROR}
	}
}

// checkGrant refuses a grant that does not fit the request or is already
// revoked by a revocation received while it was being issued. ch is the
// context hash of the request the grant was asked for: the grant's ctx
// claim must equal it (access-grant.md section 2.1, section 7.5).
func (p *PEP) checkGrant(g *edgev1.AccessGrant, app *edgev1.Application, s *edgev1.Session, ch string) (*grant.Claims, error) {
	if g.GetToken() == "" || g.GetApplicationId() != app.GetApplicationId() {
		return nil, errors.New("grant does not name the application")
	}
	if g.GetRayGroupId() == "" {
		return nil, errors.New("grant names no ray group")
	}
	now := p.clock()
	if !now.Before(g.GetExpiresAt().AsTime()) {
		return nil, errors.New("grant already expired")
	}
	p.mu.Lock()
	revoked, reissueAt := p.revs.revokes(g, s)
	p.mu.Unlock()
	if revoked && !reissueAt.IsZero() {
		return nil, &scopeWindowError{reissueAt: reissueAt}
	}
	if revoked {
		return nil, errors.New("grant is revoked")
	}
	// A fresh grant never needs its grace period.
	c, err := p.verifyGrant(g.GetToken(), now, nil)
	if err != nil {
		return nil, err
	}
	if c.JTI != g.GetJti() || c.App != g.GetApplicationId() || c.CG != g.GetRayGroupId() ||
		!c.EXP.Equal(g.GetExpiresAt().AsTime()) || (s != nil && c.SID != s.GetSessionId()) {
		return nil, errors.New("grant token does not match the decision")
	}
	if ch == "" || c.Ctx != ch {
		return nil, errors.New("grant ctx claim does not match the client context")
	}
	return c, nil
}

// verifyGrant verifies token at now with the shared IF-5 verifier
// (access-grant.md section 3): the configured keys, the local allow-list
// and the revocations the data plane holds. allowGrace decides step 7's
// grace period; nil never allows it.
func (p *PEP) verifyGrant(token string, now time.Time, allowGrace func(*grant.Claims) bool) (*grant.Claims, error) {
	if p.Keys == nil || p.ExpectedGroup == nil {
		return nil, errors.New("edge: no grant verification keys")
	}
	v := grant.Verifier{Keys: p.Keys(), ExpectedGroup: p.ExpectedGroup, Revocations: pepRevocations{p}, AllowGrace: allowGrace}
	return v.Verify(token, now)
}

func (p *PEP) dropLocked(e *grantEntry) {
	e.closeStreamsLocked()
	e.closed = true
	e.transport.CloseIdleConnections()
	p.mu.Lock()
	if p.entries[e.key] == e {
		delete(p.entries, e.key)
	}
	p.mu.Unlock()
}

func (e *grantEntry) closeStreamsLocked() {
	e.smu.Lock()
	conns := make([]*trackedConn, 0, len(e.streams))
	for c := range e.streams {
		conns = append(conns, c)
	}
	clear(e.streams)
	e.smu.Unlock()
	for _, c := range conns {
		_ = c.Conn.Close()
	}
	e.transport.CloseIdleConnections()
}

func (e *grantEntry) streamCount() int {
	e.smu.Lock()
	defer e.smu.Unlock()
	return len(e.streams)
}

func (p *PEP) newTransport(e *grantEntry) *http.Transport {
	t := &http.Transport{
		DialContext:         func(ctx context.Context, _, _ string) (net.Conn, error) { return e.dial(ctx) },
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true,
	}
	if h := e.app.GetHttp(); h != nil {
		if d := h.GetResponseHeaderTimeout().AsDuration(); d > 0 {
			t.ResponseHeaderTimeout = d
		}
		if d := h.GetIdleTimeout().AsDuration(); d > 0 {
			t.IdleConnTimeout = d
		}
	}
	return t
}

// StreamRejectedError is returned when a ray refuses a stream.
type StreamRejectedError struct{ Reject *tunnelv1.StreamReject }

func (e *StreamRejectedError) Error() string {
	return fmt.Sprintf("edge: stream rejected: %s", e.Reject.GetCode())
}

// dial opens a tunnel stream with the current grant (flow A step 7). The
// current grant is always one for the entry's own client context: a
// context change replaces the entry (Authorize), and renewal keeps the
// context, so a request never dials with a grant of another context
// (section 7.5).
func (e *grantEntry) dial(ctx context.Context) (net.Conn, error) {
	e.mu.Lock()
	if e.closed || !e.ready {
		e.mu.Unlock()
		return nil, errors.New("edge: grant revoked")
	}
	g := e.grant
	if !e.usableLocked(e.p.clock()) {
		e.mu.Unlock()
		return nil, errors.New("edge: grant expired")
	}
	e.mu.Unlock()
	reqID := logging.RequestID(ctx)
	if !logging.ValidRequestID(reqID) {
		reqID = logging.NewRequestID()
	}
	conn, res, err := e.p.Tunnels.OpenStream(ctx, g.GetRayGroupId(), &tunnelv1.StreamOpen{
		StreamType:    tunnelv1.StreamType_STREAM_TYPE_TCP,
		ApplicationId: e.app.GetApplicationId(),
		AccessGrant:   g.GetToken(),
		RequestId:     reqID,
	})
	if err != nil {
		return nil, err
	}
	if rej := res.GetReject(); rej != nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, &StreamRejectedError{Reject: rej}
	}
	tc := &trackedConn{Conn: conn, e: e, jti: g.GetJti(), ray: res.GetAccept().GetRayId()}
	e.mu.Lock()
	closed := e.closed
	e.mu.Unlock()
	if closed {
		_ = conn.Close()
		return nil, errors.New("edge: grant revoked")
	}
	e.smu.Lock()
	e.streams[tc] = struct{}{}
	e.smu.Unlock()
	// The ray logs the same request ID when it accepts the stream, so one
	// request can be followed from the edge into the ray (FR-MON-01,
	// api/spec/observability.md section 4.1). reqID is logged explicitly:
	// it may have been generated here when the context carried none.
	if l := e.p.Logger; l != nil {
		l.Info("tunnel stream opened", "request_id", reqID, "application_id", e.app.GetApplicationId(),
			"ray_group", g.GetRayGroupId(), "ray_id", tc.ray, "grant_jti", tc.jti)
	}
	return tc, nil
}

// trackedConn is a tunnel stream registered with its grant entry, so that
// revocations can close it.
type trackedConn struct {
	net.Conn
	e    *grantEntry
	jti  string
	ray  string
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.e.smu.Lock()
		delete(c.e.streams, c)
		c.e.smu.Unlock()
	})
	return c.Conn.Close()
}

// DropSession closes all streams and grants of a session, for logout.
func (p *PEP) DropSession(token string) {
	k := SessionKey(token)
	p.closeMatching(func(e *grantEntry) bool { return e.key.session == k })
}

// closeMatching closes and removes every entry for which match is true.
// match runs with the entry locked.
func (p *PEP) closeMatching(match func(*grantEntry) bool) int {
	p.mu.Lock()
	all := make([]*grantEntry, 0, len(p.entries))
	for _, e := range p.entries {
		all = append(all, e)
	}
	p.mu.Unlock()
	n := 0
	for _, e := range all {
		e.mu.Lock()
		if !e.closed && match(e) {
			p.dropLocked(e)
			n++
		}
		e.mu.Unlock()
	}
	return n
}

// ApplyRevocations closes the streams and drops the grants each revocation
// covers (section 7.5, api/spec/access-grant.md section 3) and keeps the
// revocations until keep_until, so grants issued concurrently are refused.
func (p *PEP) ApplyRevocations(revs []*edgev1.Revocation) {
	p.mu.Lock()
	for _, r := range revs {
		p.revs.add(r)
	}
	p.revs.prune(p.clock())
	p.InvalidateVerifications()
	p.mu.Unlock()
	for _, r := range revs {
		var n int
		switch t := r.GetTarget().(type) {
		case *edgev1.Revocation_SessionTokenSha256:
			n = p.closeMatching(func(e *grantEntry) bool { return string(e.key.session[:]) == string(t.SessionTokenSha256) })
		case *edgev1.Revocation_UserId:
			at := r.GetRevokedAt().AsTime()
			n = p.closeMatching(func(e *grantEntry) bool {
				return e.ready && e.session.GetUser().GetUserId() == t.UserId && !e.grant.GetIssuedAt().AsTime().After(at)
			})
		case *edgev1.Revocation_ApplicationId:
			at := r.GetRevokedAt().AsTime()
			n = p.closeMatching(func(e *grantEntry) bool {
				return e.key.app == t.ApplicationId && (!e.ready || !e.grant.GetIssuedAt().AsTime().After(at))
			})
		case *edgev1.Revocation_GrantJti:
			n = p.closeMatching(func(e *grantEntry) bool {
				if e.ready && e.grant.GetJti() == t.GrantJti {
					return true
				}
				e.smu.Lock()
				defer e.smu.Unlock()
				for c := range e.streams {
					if c.jti == t.GrantJti {
						return true
					}
				}
				return false
			})
		case *edgev1.Revocation_RayId:
			p.closeStreamsOfRay(t.RayId)
		}
		if n > 0 {
			p.Logger.Info("revocation applied", "sequence", r.GetSequence(), "reason", r.GetReason().String(), "grants", n)
		}
	}
}

func (p *PEP) closeStreamsOfRay(id string) {
	p.mu.Lock()
	all := make([]*grantEntry, 0, len(p.entries))
	for _, e := range p.entries {
		all = append(all, e)
	}
	p.mu.Unlock()
	for _, e := range all {
		e.smu.Lock()
		for c := range e.streams {
			if c.ray == id {
				_ = c.Conn.Close()
				delete(e.streams, c)
			}
		}
		e.smu.Unlock()
	}
}

// RenewLoop renews grants before expiry while their session uses them
// (flow A step 9, section 7.5) and expires unused ones.
func (p *PEP) RenewLoop(ctx context.Context) {
	t := time.NewTicker(p.renewTick())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.renewDue(ctx)
		}
	}
}

// Renewal pacing (ADR-0090 decision 2, NFR-PERF-03). Grants issued
// together become due together; starting every due renewal at once queued
// hundreds of decisions in the control plane in one tick (issue #409).
const (
	// renewInterval is the tick of RenewLoop. The renewals that one tick
	// starts are spread evenly over it.
	renewInterval = time.Second
	// maxRenewalStartsPerTick bounds the renewals one tick starts; the
	// others stay due and start in a later tick, earliest expiry first.
	maxRenewalStartsPerTick = 50
	// urgentRenewal exempts a grant from maxRenewalStartsPerTick when it
	// expires within this time or already has: access-grant.md section 4
	// has the data plane renew at the latest 60 seconds before exp, so
	// the cap only defers grants inside the control plane's jitter window
	// (ADR-0090). Capped grants (renewed at their end), grants used in
	// degraded mode and grants issued without jitter are urgent too; their
	// renewal attempts start in every tick, as before, so the degraded-mode
	// limit and expiry still end them on time (NFR-HA-02).
	urgentRenewal = 60 * time.Second
)

func (p *PEP) renewTick() time.Duration {
	if p.renewEvery > 0 {
		return p.renewEvery
	}
	return renewInterval
}

func (p *PEP) renewDue(ctx context.Context) {
	now := p.clock()
	p.mu.Lock()
	all := make([]*grantEntry, 0, len(p.entries))
	for _, e := range p.entries {
		all = append(all, e)
	}
	p.revs.prune(now)
	p.mu.Unlock()
	type dueEntry struct {
		e   *grantEntry
		exp time.Time
	}
	var due []dueEntry
	for _, e := range all {
		e.mu.Lock()
		if e.closed || !e.ready || e.renewing {
			e.mu.Unlock()
			continue
		}
		exp := e.grant.GetExpiresAt().AsTime()
		active := e.streamCount() > 0 || e.lastUsed.After(e.grant.GetIssuedAt().AsTime())
		switch {
		case !active && !now.Before(exp):
			// Unused and expired: forget it.
			p.dropLocked(e)
		case active && !now.Before(e.renewAt()):
			due = append(due, dueEntry{e, exp})
		}
		e.mu.Unlock()
	}
	// Earliest expiry first, so a backlog delays the grants with the most
	// time left.
	slices.SortFunc(due, func(a, b dueEntry) int { return a.exp.Compare(b.exp) })
	start := make([]*grantEntry, 0, min(len(due), maxRenewalStartsPerTick))
	for i, d := range due {
		if i >= maxRenewalStartsPerTick && now.Before(d.exp.Add(-urgentRenewal)) {
			continue // stays due; a later tick starts it
		}
		d.e.mu.Lock()
		if !d.e.closed && !d.e.renewing {
			d.e.renewing = true
			start = append(start, d.e)
		}
		d.e.mu.Unlock()
	}
	p.startRenewals(ctx, start)
}

// startRenewals starts the renewals of entries already marked renewing,
// spread evenly over one tick, so the control plane sees a steady rate
// instead of a burst at the start of the tick.
func (p *PEP) startRenewals(ctx context.Context, start []*grantEntry) {
	switch len(start) {
	case 0:
		return
	case 1:
		go p.renew(ctx, start[0])
		return
	}
	gap := p.renewTick() / time.Duration(len(start))
	go func() {
		t := time.NewTimer(gap)
		defer t.Stop()
		for i, e := range start {
			if i > 0 {
				select {
				case <-ctx.Done():
					for _, rest := range start[i:] {
						rest.mu.Lock()
						rest.renewing = false
						rest.mu.Unlock()
					}
					return
				case <-t.C:
					t.Reset(gap)
				}
			}
			go p.renew(ctx, e)
		}
	}()
}

func (e *grantEntry) renewAt() time.Time {
	if ra := e.grant.GetRenewAfter(); ra != nil {
		return ra.AsTime()
	}
	iat, exp := e.grant.GetIssuedAt().AsTime(), e.grant.GetExpiresAt().AsTime()
	return iat.Add(exp.Sub(iat) * 2 / 3)
}

func (p *PEP) renew(ctx context.Context, e *grantEntry) {
	e.mu.Lock()
	if e.closed {
		// Revoked or closed while its paced start waited (FR-POL-07): no
		// control plane call for a result that would be discarded.
		e.renewing = false
		e.mu.Unlock()
		return
	}
	req := &edgev1.RenewGrantRequest{SessionToken: e.token, ApplicationId: e.key.app, PreviousJti: e.grant.GetJti(), Context: e.lastCtx}
	e.mu.Unlock()
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	resp, err := p.Access.RenewGrant(rctx, req)
	cancel()

	e.mu.Lock()
	defer e.mu.Unlock()
	e.renewing = false
	if e.closed {
		return
	}
	now := p.clock()
	if err != nil {
		code := status.Code(err)
		if code == codes.Unauthenticated {
			p.markReached(now)
			p.Logger.Info("grant renewal: session ended", "session_id", e.session.GetSessionId())
			p.dropLocked(e)
			return
		}
		if !controlPlaneUnreachable(ctx, err) {
			// The control plane answered with an error: no degraded mode.
			// Keep the grant until it expires and retry renewal meanwhile.
			p.markReached(now)
			e.clearDegradedLocked()
			if !now.Before(e.grant.GetExpiresAt().AsTime()) {
				p.Logger.Warn("grant renewal failed after expiry; closing streams", "session_id", e.session.GetSessionId(), "error", err)
				p.dropLocked(e)
			}
			return
		}
		// The control plane is unreachable: keep established streams until
		// the degraded-mode limit after expiry (NFR-HA-02).
		if !now.Before(e.degradedLimit()) {
			p.Logger.Warn("grant renewal failed past the degraded-mode limit; closing streams", "session_id", e.session.GetSessionId(), "error", err)
			p.dropLocked(e)
			return
		}
		e.degraded, e.degradedSince = true, now
		return
	}
	p.markReached(now)
	g, denial := decisionOf(resp.GetDecision())
	if denial != nil {
		p.Logger.Info("grant renewal denied; closing streams", "session_id", e.session.GetSessionId(),
			"application_id", e.key.app, "reason", denial.GetReason().String(), "revocation_reason", edgev1.RevocationReason_REVOCATION_REASON_RENEWAL_DENIED.String())
		p.dropLocked(e)
		return
	}
	claims, err := p.checkGrant(g, e.app, e.session, e.ctxHash)
	if err != nil {
		p.Logger.Warn("renewed grant refused; closing streams", "session_id", e.session.GetSessionId(), "grant_jti", g.GetJti(), "error", err)
		p.dropLocked(e)
		return
	}
	e.grant, e.claims = g, claims
	e.clearDegradedLocked()
}

// pepRevocations answers step 9 of the IF-5 verifier from the revocations
// the PEP holds.
type pepRevocations struct{ p *PEP }

func (r pepRevocations) RevokedJTI(jti string) bool {
	return r.find(func(rv *edgev1.Revocation) bool { return rv.GetGrantJti() == jti && jti != "" })
}

func (r pepRevocations) SessionRevoked(sid string) bool {
	return r.find(func(rv *edgev1.Revocation) bool {
		return rv.GetSessionTokenSha256() != nil && sid != "" && rv.GetSessionId() == sid
	})
}

func (r pepRevocations) UserRevokedAt(sub string) (time.Time, bool) {
	return r.latest(func(rv *edgev1.Revocation) bool { return rv.GetUserId() == sub && sub != "" })
}

func (r pepRevocations) ApplicationRevokedAt(app string) (time.Time, bool) {
	return r.latest(func(rv *edgev1.Revocation) bool { return rv.GetApplicationId() == app && app != "" })
}

func (r pepRevocations) find(match func(*edgev1.Revocation) bool) bool {
	_, ok := r.latest(match)
	return ok
}

func (r pepRevocations) latest(match func(*edgev1.Revocation) bool) (time.Time, bool) {
	r.p.mu.Lock()
	defer r.p.mu.Unlock()
	var at time.Time
	found := false
	for _, rv := range r.p.revs.entries {
		if match(rv) {
			if t := rv.GetRevokedAt().AsTime(); !found || t.After(at) {
				at = t
			}
			found = true
		}
	}
	return at, found
}

// revocationList keeps revocations until keep_until.
type revocationList struct {
	entries []*edgev1.Revocation
}

func (l *revocationList) add(r *edgev1.Revocation) { l.entries = append(l.entries, r) }

func (l *revocationList) prune(now time.Time) {
	out := l.entries[:0]
	for _, r := range l.entries {
		if ku := r.GetKeepUntil(); ku == nil || now.Before(ku.AsTime()) {
			out = append(out, r)
		}
	}
	l.entries = out
}

// revokes reports whether g, issued to session s, is covered by a kept
// revocation. reissueAt is set when only user or application scopes cover
// g: it is the first time from which a grant the control plane issues has
// an iat after every one of those scopes' revoked_at, because iat is
// truncated to the second and revoked_at is a whole second (access-grant.md
// section 3, ADR-0010). It is zero when a session scope or the grant's jti
// covers g, which no later grant escapes.
func (l *revocationList) revokes(g *edgev1.AccessGrant, s *edgev1.Session) (revoked bool, reissueAt time.Time) {
	iat := g.GetIssuedAt().AsTime()
	scope := func(at time.Time) {
		if iat.After(at) {
			return
		}
		revoked = true
		if next := at.Truncate(time.Second).Add(time.Second); next.After(reissueAt) {
			reissueAt = next
		}
	}
	for _, r := range l.entries {
		switch t := r.GetTarget().(type) {
		case *edgev1.Revocation_SessionTokenSha256:
			if r.GetSessionId() != "" && r.GetSessionId() == s.GetSessionId() {
				return true, time.Time{}
			}
		case *edgev1.Revocation_UserId:
			if t.UserId == s.GetUser().GetUserId() {
				scope(r.GetRevokedAt().AsTime())
			}
		case *edgev1.Revocation_ApplicationId:
			if t.ApplicationId == g.GetApplicationId() {
				scope(r.GetRevokedAt().AsTime())
			}
		case *edgev1.Revocation_GrantJti:
			if t.GrantJti == g.GetJti() {
				return true, time.Time{}
			}
		}
	}
	return revoked, reissueAt
}
