package edge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"
)

// Cookie names (IF-6). All are host-only (__Host- prefix: Secure, Path=/,
// no Domain), HttpOnly and SameSite=Lax (section 5.4, section 8.3).
const (
	// CookiePortal holds the session token on the portal host.
	CookiePortal = "__Host-zeroray-portal"
	// CookieApp holds the sealed application session on an application host.
	CookieApp = "__Host-zeroray-app"
	// CookieLogin binds a login transaction to the browser that started it
	// (StartLoginResponse.browser_binding).
	CookieLogin = "__Host-zeroray-login"
)

// HeaderCSRF carries the session-bound CSRF token (IF-6).
const HeaderCSRF = "X-Zeroray-CSRF"

// Sealing purposes, bound as additional data so a value sealed for one use
// cannot be replayed as another.
const (
	purposeTicket    = "handoff-ticket"
	purposeAppCookie = "app-cookie"
)

// ticketLifetime is the validity of a handoff ticket (IF-6).
const ticketLifetime = 60 * time.Second

func setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func clearCookie(w http.ResponseWriter, name string) { setCookie(w, name, "", -1) }

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

// CSRFToken returns the CSRF token bound to a session: base64url of
// SHA-256 over a domain label and the session token. Every replica derives
// the same value without shared state, and it does not reveal the token
// (ADR-0022).
func CSRFToken(sessionToken string) string {
	sum := sha256.Sum256([]byte("zeroray/csrf/v1\x00" + sessionToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func validCSRF(r *http.Request, sessionToken string) bool {
	got := r.Header.Get(HeaderCSRF)
	want := CSRFToken(sessionToken)
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// ticket is the content of a handoff ticket.
type ticket struct {
	Token string `json:"t"`
	App   string `json:"a"`
	Exp   int64  `json:"e"`
	Nonce string `json:"n"`
	// Binding is the handoff binding of the launching browser (ADR-0043).
	Binding string `json:"b"`
}

// appSession is the content of the application cookie.
type appSession struct {
	Token string `json:"t"`
	App   string `json:"a"`
}

func (e *Edge) issueTicket(token, appID, binding string, now time.Time) (string, time.Time, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", time.Time{}, err
	}
	exp := now.Add(ticketLifetime)
	b, _ := json.Marshal(ticket{Token: token, App: appID, Exp: exp.Unix(), Nonce: base64.RawURLEncoding.EncodeToString(nonce), Binding: binding})
	e.refreshSealKey()
	s, err := e.sealer.Seal(purposeTicket, b)
	return s, exp, err
}

var errTicket = errors.New("edge: handoff ticket invalid")

// redeemTicket opens a ticket for appID and marks it used on this replica.
// It returns the session token and the sealed handoff binding; the caller
// checks the binding after the ticket is consumed, so a failed binding
// check uses the ticket up as well (ADR-0043 decision 3).
func (e *Edge) redeemTicket(sealed, appID string, now time.Time) (token, binding string, err error) {
	e.refreshSealKey()
	b, err := e.sealer.Open(purposeTicket, sealed)
	if err != nil {
		return "", "", errTicket
	}
	var t ticket
	if err := json.Unmarshal(b, &t); err != nil || t.App != appID || t.Token == "" {
		return "", "", errTicket
	}
	exp := time.Unix(t.Exp, 0)
	if !now.Before(exp) {
		return "", "", errTicket
	}
	if !e.tickets.use(t.Nonce, exp) {
		return "", "", errTicket
	}
	return t.Token, t.Binding, nil
}

func (e *Edge) sealAppSession(token, appID string) (string, error) {
	b, _ := json.Marshal(appSession{Token: token, App: appID})
	e.refreshSealKey()
	return e.sealer.Seal(purposeAppCookie, b)
}

// appSessionToken returns the session token from the application cookie if
// it is valid for appID.
func (e *Edge) appSessionToken(r *http.Request, appID string) string {
	v := cookieValue(r, CookieApp)
	if v == "" {
		return ""
	}
	e.refreshSealKey()
	b, err := e.sealer.Open(purposeAppCookie, v)
	if err != nil {
		return ""
	}
	var s appSession
	if json.Unmarshal(b, &s) != nil || s.App != appID {
		return ""
	}
	return s.Token
}

// ticketCache remembers redeemed ticket nonces until they expire, so a
// ticket is used once per replica (IF-6, ADR-0022).
type ticketCache struct {
	mu   sync.Mutex
	used map[string]time.Time
}

func (c *ticketCache) use(nonce string, exp time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.used == nil {
		c.used = map[string]time.Time{}
	}
	if _, ok := c.used[nonce]; ok {
		return false
	}
	c.used[nonce] = exp
	return true
}

func (c *ticketCache) cleanupLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			c.mu.Lock()
			for n, exp := range c.used {
				if now.After(exp) {
					delete(c.used, n)
				}
			}
			c.mu.Unlock()
		}
	}
}

// rateLimiter is a token bucket per key, for login start, callback,
// launches and enrollment per client IP, decisions per session and per
// user, and access request creation per user (section 8.3). Every replica
// keeps its own buckets: the limits are per replica.
type rateLimiter struct {
	// perSecond and burst override rateLimitPerSecond and rateLimitBurst
	// when set.
	perSecond float64
	burst     float64

	mu      sync.Mutex
	buckets map[string]*bucket
	last    time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
	// auditAfter is when the next refusal may be audited as a lockout
	// again (lockoutAuditWindow after the last audited one).
	auditAfter time.Time
	// windowStart and failures count the failed attempts of the key in
	// the current lockoutAuditWindow, refusals included, for the attempts
	// detail of a system.lockout event (audit-cef-mapping.md section 3).
	windowStart time.Time
	failures    int
}

const (
	rateLimitPerSecond = 5
	rateLimitBurst     = 30

	// userRateLimitPerSecond and userRateLimitBurst bound the policy
	// decisions of one user across all of the user's sessions (section
	// 8.3). They are twice the per-session limit, so a single session
	// meets its own limit first and a user with several sessions cannot
	// multiply the allowance beyond this.
	userRateLimitPerSecond = 10
	userRateLimitBurst     = 60
)

// lockoutAuditWindow is the shortest interval between two lockout events
// for one key: a client that keeps sending just above the limit gets a
// token after every refill, so ending an episode on a granted request would
// audit almost every refusal (section 8.3).
const lockoutAuditWindow = time.Minute

func (l *rateLimiter) limits() (perSecond, burst float64) {
	perSecond, burst = l.perSecond, l.burst
	if perSecond <= 0 {
		perSecond = rateLimitPerSecond
	}
	if burst <= 0 {
		burst = rateLimitBurst
	}
	return perSecond, burst
}

// allow takes one token for key and reports whether it was available, and
// otherwise the seconds until one is.
func (l *rateLimiter) allow(key string, now time.Time) (bool, int) {
	ok, retry, _ := l.take(key, now, false)
	return ok, retry
}

// take is allow that, with audit set, also reports whether this refusal
// is to be audited as a lockout: the first refusal for key, and then at
// most one per lockoutAuditWindow, however the client paces its requests
// (section 8.3). A refusal with audit unset never starts the window.
func (l *rateLimiter) take(key string, now time.Time, audit bool) (ok bool, retry int, lockStart bool) {
	ok, retry, lockStart, _ = l.takeCounted(key, now, audit)
	return ok, retry, lockStart
}

// takeCounted is take that also returns the failed attempts counted for
// key in the current lockoutAuditWindow: a refusal counts, this one
// included, and so does every failure reported with fail.
func (l *rateLimiter) takeCounted(key string, now time.Time, audit bool) (ok bool, retry int, lockStart bool, failures int) {
	perSecond, burst := l.limits()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucketLocked(key, now, burst)
	b.tokens = min(burst, b.tokens+now.Sub(b.at).Seconds()*perSecond)
	b.at = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0, false, b.failures
	}
	b.failures++
	if audit && !now.Before(b.auditAfter) {
		b.auditAfter = now.Add(lockoutAuditWindow)
		return false, 1, true, b.failures
	}
	return false, 1, false, b.failures
}

// fail counts a failed attempt of key that the limiter did not refuse.
func (l *rateLimiter) fail(key string, now time.Time) {
	_, burst := l.limits()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.bucketLocked(key, now, burst).failures++
}

// bucketLocked returns the bucket of key with its failure window current,
// creating it full. l.mu is held.
func (l *rateLimiter) bucketLocked(key string, now time.Time, burst float64) *bucket {
	if l.buckets == nil {
		l.buckets = map[string]*bucket{}
	}
	if now.Sub(l.last) > time.Minute {
		for k, b := range l.buckets {
			if now.Sub(b.at) > time.Minute {
				delete(l.buckets, k)
			}
		}
		l.last = now
	}
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: burst, at: now, windowStart: now}
		l.buckets[key] = b
	}
	if now.Sub(b.windowStart) >= lockoutAuditWindow {
		b.windowStart, b.failures = now, 0
	}
	return b
}
