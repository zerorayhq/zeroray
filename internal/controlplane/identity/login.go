package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	platformmetrics "github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// loginStart is the result of startLogin.
type loginStart struct {
	AuthorizationURL string
	BrowserBinding   string
	IdpID            string
	ExpiresAt        time.Time
}

// promptLogin is the only accepted StartLoginRequest.prompt value
// (FR-IDN-04).
const promptLogin = "login"

// reauthSkew is the clock skew completeLogin allows between the identity
// provider's auth_time and the start of a prompt=login transaction
// (StartLoginRequest.prompt, IF-2).
const reauthSkew = 30 * time.Second

// startLogin creates a login transaction for the portal (flow A step 1).
// prompt "login" forces a new authentication at the identity provider
// (FR-IDN-04, StartLoginRequest.prompt).
func (s *Service) startLogin(ctx context.Context, idpID, loginHint, returnURL, prompt string, rc *edgev1.RequestContext) (*loginStart, error) {
	if !s.limiter.allow("start/" + rc.GetClientIp()) {
		return nil, problem.New(problem.KindTooManyRequests, "too many login attempts")
	}
	if prompt != "" && prompt != promptLogin {
		return nil, problem.New(problem.KindInvalidArgument, "prompt must be empty or login")
	}
	var (
		p   *idpRow
		err error
	)
	switch {
	case idpID != "":
		if !validResourceID(idpID) {
			return nil, problem.New(problem.KindInvalidArgument, "idp_id is not a resource ID")
		}
		p, err = s.loadIdP(ctx, s.db, idpID)
	case loginHint != "":
		at := strings.LastIndexByte(loginHint, '@')
		if at < 0 || at == len(loginHint)-1 {
			return nil, problem.New(problem.KindInvalidArgument, "login_hint is not an email address")
		}
		p, err = s.idpByDomain(ctx, loginHint[at+1:])
	default:
		return nil, problem.New(problem.KindInvalidArgument, "idp_id or login_hint is required")
	}
	if errors.Is(err, contracts.ErrNotFound) || (err == nil && !p.Enabled) {
		return nil, problem.New(problem.KindInvalidArgument, "unknown or disabled identity provider")
	}
	if err != nil {
		return nil, err
	}
	portal, err := s.portalOrigin(ctx)
	if err != nil {
		return nil, err
	}
	ret, err := s.validateReturnURL(ctx, returnURL, portal)
	if err != nil {
		return nil, err
	}
	redirectURI := portal.String() + portalCallbackPath
	return s.newLoginTransaction(ctx, p, sessionKindPortal, redirectURI, ret, loginHint, prompt == promptLogin)
}

// newLoginTransaction stores a login transaction and builds the
// authorization URL. With forceLogin the URL carries the OIDC parameters
// prompt=login and max_age=0 (for providers that ignore prompt), and the
// flag is stored with the transaction, whose created_at is the start time
// for the auth_time check in completeLogin (FR-IDN-04).
func (s *Service) newLoginTransaction(ctx context.Context, p *idpRow, kind, redirectURI, returnURL, loginHint string, forceLogin bool) (*loginStart, error) {
	cl, err := s.providers.get(ctx, p)
	if err != nil {
		s.log.Error("identity: identity provider unavailable", slog.String("idp_id", p.ID), slog.Any("error", err))
		return nil, problem.Wrap(err, problem.KindUnavailable, "identity provider unavailable")
	}
	cfg, err := s.oauthConfig(ctx, p, cl, kind == sessionKindAdmin, redirectURI)
	if err != nil {
		return nil, err
	}
	state, nonce, binding := newSecret(), newSecret(), newSecret()
	verifier := oauth2.GenerateVerifier()
	stateHash := hashSecret(state)
	sealedVerifier, err := s.env.Seal(ctx, []byte(verifier), loginAAD(stateHash))
	if err != nil {
		return nil, fmt.Errorf("identity: seal PKCE verifier: %w", err)
	}
	now := s.now()
	expires := now.Add(s.cfg.LoginTTL)
	if _, err := s.db.Exec(ctx, `INSERT INTO login_transactions (state_sha256, browser_binding_sha256, nonce_sha256,
		code_verifier_sealed, kind, idp_id, redirect_uri, return_url, created_at, expires_at, prompt_login)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		stateHash, hashSecret(binding), hashSecret(nonce), sealedVerifier, kind, p.ID, redirectURI, returnURL, now, expires,
		forceLogin); err != nil {
		return nil, fmt.Errorf("identity: store login transaction: %w", err)
	}
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)}
	if loginHint != "" {
		opts = append(opts, oauth2.SetAuthURLParam("login_hint", loginHint))
	}
	if forceLogin {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", promptLogin), oauth2.SetAuthURLParam("max_age", "0"))
	}
	return &loginStart{
		AuthorizationURL: cfg.AuthCodeURL(state, opts...),
		BrowserBinding:   binding,
		IdpID:            p.ID,
		ExpiresAt:        expires,
	}, nil
}

func loginAAD(stateHash []byte) []byte {
	return append([]byte("zeroray/identity/login_transactions/code_verifier/"), stateHash...)
}

// validateReturnURL accepts the portal and the hostnames of configured,
// enabled applications only (open redirect prevention, section 8.3).
func (s *Service) validateReturnURL(ctx context.Context, raw string, portal *url.URL) (string, error) {
	if raw == "" {
		return portal.String() + "/", nil
	}
	bad := problem.New(problem.KindInvalidArgument, "return_url is not the portal or a configured application")
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.User != nil || u.Opaque != "" || u.Scheme != portal.Scheme {
		return "", bad
	}
	host := strings.ToLower(u.Host)
	if host == strings.ToLower(portal.Host) {
		return u.String(), nil
	}
	if s.apps == nil || u.Port() != "" {
		return "", bad
	}
	ok, err := s.isApplicationHost(ctx, host)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", bad
	}
	return u.String(), nil
}

func (s *Service) isApplicationHost(ctx context.Context, host string) (bool, error) {
	opts := contracts.ListOptions{Limit: 200}
	for {
		page, err := s.apps.ListApplications(ctx, opts)
		if err != nil {
			return false, fmt.Errorf("identity: list applications: %w", err)
		}
		for _, a := range page.Items {
			if a.Enabled && a.Hostname != nil && strings.EqualFold(*a.Hostname, host) {
				return true, nil
			}
		}
		if page.NextCursor == "" {
			return false, nil
		}
		opts.Cursor = page.NextCursor
	}
}

// loginTx is a consumed login transaction.
type loginTx struct {
	BindingHash    []byte
	NonceHash      []byte
	VerifierSealed []byte
	Kind           string
	IdpID          string
	RedirectURI    string
	ReturnURL      string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	PromptLogin    bool
}

// errLoginFailed is the single error the data plane sees for any failed
// callback; the reason goes to the audit log only.
var errLoginFailed = problem.New(problem.KindUnauthenticated, "login failed")

// errReauthenticationFailed is returned for a prompt=login transaction whose
// ID token shows no new authentication (FAILED_PRECONDITION, IF-2
// StartLoginRequest.prompt); the data plane shows reauthentication_failed.
var errReauthenticationFailed = problem.New(problem.KindPreconditionFailed, "the identity provider did not authenticate the user again")

// loginResult is a created session.
type loginResult struct {
	Token     string
	Session   *edgev1.Session
	Row       *sessionRow
	ReturnURL string
}

// completeLogin consumes the login transaction, exchanges the code and
// creates the session (flow A step 3). For a prompt=login transaction
// (FR-IDN-04) it requires a new authentication (auth_time) and, once the new
// session is committed, ends the portal session of previousToken with logout
// semantics; previousToken is ignored otherwise.
func (s *Service) completeLogin(ctx context.Context, kind, code, state, binding, idpErr, idpErrDesc, previousToken string, src requestSource, contextSHA []byte) (*loginResult, error) {
	// The outcome is counted once per call (observability.md section 3.4,
	// ADR-0077): success once the session is committed, otherwise the
	// reason of the failure, internal for store and context errors.
	succeeded, failed := false, ""
	defer func() { s.countLogin(succeeded, failed) }()
	if !s.limiter.allow("complete/" + src.ClientIP) {
		failed = "rate_limited"
		return nil, problem.New(problem.KindTooManyRequests, "too many login attempts")
	}
	// verified holds the claims of a verified ID token; failures after
	// that point name the user (#394).
	var verified *idClaims
	// failWith audits a failed login (the reason goes to the audit log
	// only) and returns ret.
	failWith := func(ret error, idpID, reason string, cause error) error {
		failed = reason
		if cause != nil {
			s.log.Warn("identity: login failed", slog.String("reason", reason), slog.String("idp_id", idpID), slog.Any("error", cause))
		}
		ev := s.newEvent(classAuth, "login", outcomeFailure, auditActor{Type: actorUser, ID: "unknown"}, src)
		if validResourceID(idpID) {
			ev.Actor.IdP = idpID
		}
		if verified != nil {
			s.nameFailedLogin(ctx, &ev.Actor, ev.Details, idpID, *verified)
		}
		ev.Details["reason"] = reason
		if err := s.inTx(ctx, func(tx *txn) error { return tx.event(ctx, ev) }); err != nil {
			s.log.Error("identity: queue login failure event", slog.Any("error", err))
		}
		return ret
	}
	fail := func(idpID, reason string, cause error) error {
		return failWith(errLoginFailed, idpID, reason, cause)
	}
	if state == "" {
		return nil, fail("", "invalid_state", nil)
	}
	stateHash := hashSecret(state)
	var lt loginTx
	err := s.db.QueryRow(ctx, `DELETE FROM login_transactions WHERE state_sha256 = $1
		RETURNING browser_binding_sha256, nonce_sha256, code_verifier_sealed, kind, idp_id, redirect_uri, return_url,
			created_at, expires_at, prompt_login`,
		stateHash).Scan(&lt.BindingHash, &lt.NonceHash, &lt.VerifierSealed, &lt.Kind, &lt.IdpID, &lt.RedirectURI, &lt.ReturnURL,
		&lt.CreatedAt, &lt.ExpiresAt, &lt.PromptLogin)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fail("", "invalid_state", nil)
	}
	if err != nil {
		return nil, err
	}
	switch {
	case lt.Kind != kind:
		return nil, fail(lt.IdpID, "invalid_state", nil)
	case !s.now().Before(lt.ExpiresAt):
		return nil, fail(lt.IdpID, "expired", nil)
	case !equalHash(hashSecret(binding), lt.BindingHash):
		return nil, fail(lt.IdpID, "browser_binding_mismatch", nil)
	case idpErr != "":
		ev := idpErr
		if len(ev) > 64 {
			ev = ev[:64]
		}
		_ = idpErrDesc // free text from the IdP; not trusted, not stored
		return nil, fail(lt.IdpID, "idp_error:"+ev, nil)
	case code == "":
		return nil, fail(lt.IdpID, "missing_code", nil)
	}
	p, err := s.loadIdP(ctx, s.db, lt.IdpID)
	if err != nil || !p.Enabled {
		return nil, fail(lt.IdpID, "idp_unavailable", err)
	}
	cl, err := s.providers.get(ctx, p)
	if err != nil {
		return nil, fail(p.ID, "idp_unavailable", err)
	}
	admin := kind == sessionKindAdmin
	cfg, err := s.oauthConfig(ctx, p, cl, admin, lt.RedirectURI)
	if err != nil {
		return nil, fail(p.ID, "idp_unavailable", err)
	}
	verifier, err := s.env.Open(ctx, lt.VerifierSealed, loginAAD(stateHash))
	if err != nil {
		return nil, fail(p.ID, "internal", err)
	}
	octx := oidc.ClientContext(ctx, s.http)
	tok, err := cfg.Exchange(octx, code, oauth2.VerifierOption(string(verifier)))
	if err != nil {
		return nil, fail(p.ID, "code_exchange_failed", err)
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		return nil, fail(p.ID, "missing_id_token", nil)
	}
	idt, err := cl.verifier(cfg.ClientID, s.now).Verify(octx, rawID)
	if err != nil {
		return nil, fail(p.ID, "invalid_id_token", err)
	}
	if !equalHash(hashSecret(idt.Nonce), lt.NonceHash) {
		return nil, fail(p.ID, "nonce_mismatch", nil)
	}
	var raw map[string]json.RawMessage
	if err := idt.Claims(&raw); err != nil {
		return nil, fail(p.ID, "invalid_id_token", err)
	}
	claims := parseClaims(raw, p.Claims)
	// A missing person identifier never fails the login (ADR-0069
	// decision 5); the user is stored with person_key NULL.
	claims.PersonKey = personKeyFrom(p, raw)
	if claims.Subject == "" {
		return nil, fail(p.ID, "invalid_id_token", nil)
	}
	// Only claims from the configured tenant name a refused user: a token
	// of a foreign tenant carries whatever names that tenant chose, which
	// would let it put any name into the audit log (#394 review).
	tenantErr := checkTenant(p, claims)
	if tenantErr == nil {
		verified = &claims
	}
	if lt.PromptLogin && !reauthenticated(raw, lt.CreatedAt) {
		// The provider reused an earlier authentication (it ignored
		// prompt=login and max_age=0): no session; the previous one stays.
		return nil, failWith(errReauthenticationFailed, p.ID, "reauthentication_failed", nil)
	}
	if tenantErr != nil {
		return nil, fail(p.ID, "tenant_mismatch", nil)
	}
	if err := s.resolveOverage(ctx, p, &claims, tok.AccessToken); err != nil {
		return nil, fail(p.ID, "group_resolution_failed", err)
	}

	token := newSecret()
	var res *loginResult
	// Read before the transaction, which must not wait for a second pool
	// connection (#409).
	idle, absolute := s.sessionLimits(ctx)
	err = s.inTx(ctx, func(tx *txn) error {
		userID, err := s.upsertUser(ctx, tx, p.ID, claims)
		if err != nil {
			return err
		}
		changed, err := s.syncGroups(ctx, tx, p.ID, userID, claims.Groups)
		if err != nil {
			return err
		}
		if changed {
			// The user's other sessions hold grants issued for the old
			// groups (section 5.3).
			var active bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sessions WHERE user_id = $1 AND ended_at IS NULL)`,
				userID).Scan(&active); err != nil {
				return err
			}
			if active {
				if err := tx.revokeUser(ctx, userID, revokeUserChanged); err != nil {
					return err
				}
			}
		}
		if admin {
			// Admin login needs a mapped group (FR-ADM-02); no session is
			// created otherwise.
			roles, err := adminRoles(ctx, tx, userID, p.ID)
			if err != nil {
				return err
			}
			if len(roles) == 0 {
				return errNoAdminRole
			}
		}
		x, err := s.createSession(ctx, tx, kind, userID, p, claims, tok, src, contextSHA, token, idle, absolute)
		if err != nil {
			return err
		}
		groups, err := s.sessionGroups(ctx, tx, userID)
		if err != nil {
			return err
		}
		ev := s.newEvent(classAuth, "login", outcomeSuccess, sessionActor(x), src)
		ev.Target = &auditTarget{Type: "session", ID: x.ID}
		ev.SessionID = x.ID
		ev.Details["amr"] = stringsOrEmpty(claims.AMR)
		if claims.ACR != "" {
			ev.Details["acr"] = claims.ACR
		}
		ev.Details["groups_count"] = len(groups)
		ev.Details["session_kind"] = kind
		if err := tx.event(ctx, ev); err != nil {
			return err
		}
		res = &loginResult{Token: token, Session: toEdgeSession(x, groups), Row: x, ReturnURL: lt.ReturnURL}
		return nil
	})
	if errors.Is(err, errNoAdminRole) {
		_ = fail(p.ID, "no_admin_role", nil)
		return nil, errNoAdminRole
	}
	if err != nil {
		return nil, err
	}
	if lt.PromptLogin && previousToken != "" {
		// The new session is committed; the session it replaces ends with
		// logout semantics (CompleteLoginRequest.previous_session_token):
		// its application sessions end, logout revocations are pushed and
		// an auth logout event is written. A failure here does not undo the
		// login; the old session still ends at its timeouts.
		if _, err := s.logout(ctx, previousToken, endLogout, src); err != nil {
			s.log.Error("identity: end replaced session", slog.Any("error", err))
		}
	}
	succeeded = true
	return res, nil
}

// countLogin counts one sign-in: zeroray_controlplane_logins_total by
// outcome and, for a failure, zeroray_controlplane_login_failures_total
// by reason. An identity provider error code ("idp_error:<code>") counts
// as idp_error, so the label stays within the documented set.
func (s *Service) countLogin(succeeded bool, reason string) {
	if s.metrics == nil {
		return
	}
	if succeeded {
		s.metrics.Logins.WithLabelValues("success").Inc()
		return
	}
	if reason == "" {
		reason = "internal"
	}
	if strings.HasPrefix(reason, "idp_error:") {
		reason = "idp_error"
	}
	s.metrics.Logins.WithLabelValues("failure").Inc()
	s.metrics.LoginFailures.WithLabelValues(platformmetrics.Reason(reason, platformmetrics.LoginFailureReasons)).Inc()
}

// reauthenticated reports whether the ID token's auth_time shows an
// authentication no earlier than start minus reauthSkew (FR-IDN-04). A
// missing or malformed auth_time is no proof of a new authentication.
func reauthenticated(raw map[string]json.RawMessage, start time.Time) bool {
	v, ok := raw["auth_time"]
	if !ok {
		return false
	}
	var at float64
	if err := json.Unmarshal(v, &at); err != nil || at <= 0 || at > 1e12 {
		return false
	}
	sec, frac := math.Modf(at)
	authTime := time.Unix(int64(sec), int64(frac*1e9))
	return !authTime.Before(start.Add(-reauthSkew))
}

func stringsOrEmpty(v []string) []any {
	out := make([]any, 0, len(v))
	for _, s := range v {
		out = append(out, s)
	}
	return out
}

// upsertUser creates or updates the shadow user keyed by (idp_id, subject)
// and returns its ID. person_key is rewritten at every login, to NULL when
// the ID token lacks the identifier (ADR-0069 decision 5).
func (s *Service) upsertUser(ctx context.Context, tx *txn, idpID string, c idClaims) (string, error) {
	now := s.now()
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO users (id, idp_id, subject, username, display_name, email, created_at, last_seen_at,
			person_key)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $7, NULLIF($8, ''))
		ON CONFLICT (idp_id, subject) DO UPDATE SET username = EXCLUDED.username,
			display_name = EXCLUDED.display_name, email = EXCLUDED.email, last_seen_at = EXCLUDED.last_seen_at,
			person_key = EXCLUDED.person_key
		RETURNING id`,
		newID(), idpID, c.Subject, c.Username, displayName(c), c.Email, now, c.PersonKey).Scan(&id)
	return id, err
}

// nameFailedLogin fills the actor of a login failure that happened after
// the ID token was verified and its tenant checked (#394, FR-IDN-03): the
// ID of the stored user if the provider's subject is known, else "unknown",
// the email or user name as name (as sessionActor names the user of a
// successful login), and the subject in the details, so an administrator
// can tell who was refused. A store error only leaves the ID "unknown".
func (s *Service) nameFailedLogin(ctx context.Context, a *auditActor, details map[string]any, idpID string, c idClaims) {
	if validResourceID(idpID) {
		var id string
		if err := s.db.QueryRow(ctx, `SELECT id FROM users WHERE idp_id = $1 AND subject = $2`, idpID, c.Subject).Scan(&id); err == nil {
			a.ID = id
		}
	}
	for _, v := range []string{c.Email, c.Username} {
		if v != "" {
			a.Name = truncate(v, 256)
			break
		}
	}
	details["subject"] = truncate(c.Subject, 256)
}

func displayName(c idClaims) string {
	for _, v := range []string{c.DisplayName, c.Username, c.Email, c.Subject} {
		if v != "" {
			return v
		}
	}
	return ""
}

// syncGroups makes the user's memberships equal to the groups claim,
// creating shadow groups as needed (FR-IDN-03). It reports whether the
// memberships changed.
func (s *Service) syncGroups(ctx context.Context, tx *txn, idpID, userID string, external []string) (bool, error) {
	now := s.now()
	slices.Sort(external)
	external = slices.Compact(external)
	ids := make([]string, 0, len(external))
	for _, ext := range external {
		if ext == "" {
			continue
		}
		var gid string
		err := tx.QueryRow(ctx, `INSERT INTO groups (id, idp_id, external_id, display_name, created_at, last_seen_at)
			VALUES ($1, $2, $3, $4, $5, $5)
			ON CONFLICT (idp_id, external_id) DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at
			RETURNING id`, newID(), idpID, ext, groupDisplayName(ext), now).Scan(&gid)
		if err != nil {
			return false, err
		}
		ids = append(ids, gid)
	}
	del, err := tx.Exec(ctx, `DELETE FROM user_groups WHERE user_id = $1 AND NOT (group_id = ANY($2))`, userID, ids)
	if err != nil {
		return false, err
	}
	ins, err := tx.Exec(ctx, `INSERT INTO user_groups (user_id, group_id) SELECT $1, unnest($2::uuid[])
		ON CONFLICT DO NOTHING`, userID, ids)
	if err != nil {
		return false, err
	}
	return del.RowsAffected() > 0 || ins.RowsAffected() > 0, nil
}

// groupDisplayName derives a display name from an external group ID: the
// last path element for Keycloak full paths, otherwise the ID itself.
func groupDisplayName(ext string) string {
	if i := strings.LastIndexByte(ext, '/'); i >= 0 && i < len(ext)-1 {
		return ext[i+1:]
	}
	return ext
}

// createSession inserts a session for a completed login.
// idle and absolute are the session limits, read before tx (#409).
func (s *Service) createSession(ctx context.Context, tx *txn, kind, userID string, p *idpRow, c idClaims, tok *oauth2.Token, src requestSource, contextSHA []byte, token string, idle, absolute time.Duration) (*sessionRow, error) {
	now := s.now()
	x := &sessionRow{
		ID:            newID(),
		Kind:          kind,
		UserID:        userID,
		IdpID:         p.ID,
		AMR:           c.AMR,
		ACR:           c.ACR,
		ClientIP:      src.ClientIP,
		UserAgent:     src.UserAgent,
		ContextSHA:    contextSHA,
		CreatedAt:     now,
		LastSeenAt:    now,
		ExpiresAt:     now.Add(absolute),
		LastRefreshAt: now,
		Subject:       c.Subject,
		Username:      c.Username,
		DisplayName:   displayName(c),
		Email:         c.Email,
	}
	x.IdleExpiresAt = now.Add(idle)
	if x.IdleExpiresAt.After(x.ExpiresAt) {
		x.IdleExpiresAt = x.ExpiresAt
	}
	if x.AMR == nil {
		x.AMR = []string{}
	}
	if tok.RefreshToken != "" {
		sealed, err := s.sealSecret(ctx, "sessions", x.ID, "refresh_token", tok.RefreshToken)
		if err != nil {
			return nil, err
		}
		x.RefreshSealed = sealed
		next := now.Add(s.cfg.RefreshInterval)
		x.NextRefreshAt = &next
	}
	if kind == sessionKindPortal && p.Type == providerEntra {
		x.LogoutHint = c.LoginHint
	}
	_, err := tx.Exec(ctx, `INSERT INTO sessions (id, token_sha256, kind, user_id, idp_id, amr, acr, client_ip, user_agent,
		context_sha256, created_at, last_seen_at, idle_expires_at, expires_at, refresh_token_sealed, next_refresh_at,
		last_refresh_at, logout_hint) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11, $12, $13, $14, $15, $11, $16)`,
		x.ID, hashSecret(token), kind, userID, p.ID, x.AMR, x.ACR, x.ClientIP, x.UserAgent, x.ContextSHA,
		now, x.IdleExpiresAt, x.ExpiresAt, x.RefreshSealed, x.NextRefreshAt, x.LogoutHint)
	if err != nil {
		return nil, err
	}
	return x, nil
}

// logout ends the session of a token. Unknown and ended sessions succeed
// (idempotent, IF-2).
func (s *Service) logout(ctx context.Context, token, reason string, src requestSource) (endSessionURL string, err error) {
	var x *sessionRow
	err = s.inTx(ctx, func(tx *txn) error {
		x, err = s.loadPortalSessionByToken(ctx, tx, token, true)
		if errors.Is(err, contracts.ErrNotFound) {
			x = nil
			return nil
		}
		if err != nil {
			return err
		}
		if x.EndedAt != nil {
			return nil
		}
		return s.endSessionTx(ctx, tx, x, reason, endInfo{src: src})
	})
	if err != nil || x == nil {
		return "", err
	}
	return s.endSessionURL(ctx, x), nil
}

// loggedOutPath is the portal page the identity provider returns to after
// logout; unlike the portal root it never starts a login (web/portal).
const loggedOutPath = "/logged-out"

// endSessionURL builds the RP-initiated logout URL. It names the client
// instead of sending an ID token hint, so no IdP token reaches the data
// plane (section 6.2, ADR-0018 decision 5). For Microsoft Entra ID it adds
// logout_hint, the opaque login_hint claim, so Entra ID does not ask which
// account to sign out. Portal sessions return to the logged-out page,
// which does not sign in again (FR-IDN-06, ADR-0062).
func (s *Service) endSessionURL(ctx context.Context, x *sessionRow) string {
	p, err := s.loadIdP(ctx, s.db, x.IdpID)
	if err != nil {
		return ""
	}
	cl, err := s.providers.get(ctx, p)
	if err != nil || cl.endSession == "" {
		return ""
	}
	u, err := url.Parse(cl.endSession)
	if err != nil {
		return ""
	}
	q := u.Query()
	clientID := p.ClientID
	if x.Kind == sessionKindAdmin && p.AdminClientID != nil {
		clientID = *p.AdminClientID
	}
	q.Set("client_id", clientID)
	if p.Type == providerEntra && x.LogoutHint != "" {
		q.Set("logout_hint", x.LogoutHint)
	}
	if portal, err := s.portalOrigin(ctx); err == nil && x.Kind == sessionKindPortal {
		q.Set("post_logout_redirect_uri", portal.String()+loggedOutPath)
	}
	u.RawQuery = q.Encode()
	return u.String()
}
