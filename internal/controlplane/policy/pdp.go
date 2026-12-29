package policy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/policy"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

var (
	resourceIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	requestIDPattern  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

// SessionResolver resolves an opaque session token to the session with its
// user, groups and authentication claims. WS2's AuthService implementation
// (edgev1.AuthServiceServer) satisfies it in process (ADR-0019).
type SessionResolver interface {
	GetSession(ctx context.Context, req *edgev1.GetSessionRequest) (*edgev1.GetSessionResponse, error)
}

// renewBefore is how long before expiry the data plane should renew
// (api/spec/access-grant.md section 4: at the latest 60 seconds before).
const renewBefore = 60 * time.Second

// renewJitter is the width of the window before exp - renewBefore in which
// the renew_after of an uncapped grant falls at random (ADR-0090 decision
// 1), so that grants issued together are not renewed together
// (NFR-PERF-03). Renewal therefore starts between 90 and 60 seconds before
// expiry, never later than section 4 of access-grant.md allows.
const renewJitter = 30 * time.Second

// pendingRetry is the retry_after of a pending decision.
const pendingRetry = 2 * time.Second

// PDP is the policy decision point: the IF-2 AccessService.
type PDP struct {
	edgev1.UnimplementedAccessServiceServer

	store        Store
	applications contracts.ApplicationReader
	sessions     SessionResolver
	audit        contracts.AuditSink
	signer       contracts.GrantSigner
	revocations  *Revocations
	now          func() time.Time
	log          *slog.Logger
	docs         *documentCache
	enrich       enricher
	webhooks     *webhooks
	metrics      *metrics
	// degradedGrace reads the dgr claim of issued grants (ADR-0042).
	degradedGrace func() time.Duration
	// remote builds the signed remote connection parameters (IF-3).
	remote *remote
	// temp is the time-limited access store (ADR-0069); nil turns
	// temporary_access rules false.
	temp TemporaryAccessStore
	// grouped records grants with the decision's audit event when the
	// audit sink and the store support it (ADR-0089 decision 5).
	grouped groupedGrants
	// appPolicies reads an application's policy by application ID
	// (PGStore, ADR-0089 decision 6); nil reads it after the application.
	appPolicies applicationPolicyReader
	// jitter returns a random duration in [0, n) for renew_after
	// (renewAfter); nil uses math/rand/v2. Tests set it.
	jitter func(n time.Duration) time.Duration
}

// applicationPolicyReader reads the policy assigned to an application.
type applicationPolicyReader interface {
	applicationPolicy(ctx context.Context, appID string) (PolicyRecord, error)
}

var _ edgev1.AccessServiceServer = (*PDP)(nil)

// documentCache keeps parsed policy documents by policy ID and version.
// Versions are immutable (policy_versions), so a decision parses a document
// only once per version (NFR-PERF-03). Parsed documents are read-only.
type documentCache struct {
	mu   sync.Mutex
	docs map[string]*policy.Document
}

const documentCacheSize = 4096

func newDocumentCache() *documentCache {
	return &documentCache{docs: map[string]*policy.Document{}}
}

// parse returns the parsed document of rec. A nil cache parses every time.
func (c *documentCache) parse(rec PolicyRecord) (*policy.Document, error) {
	if c == nil {
		return parseDocument(rec.Document)
	}
	key := rec.ID + "@" + strconv.Itoa(rec.Version)
	c.mu.Lock()
	d, ok := c.docs[key]
	c.mu.Unlock()
	if ok {
		return d, nil
	}
	d, err := parseDocument(rec.Document)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if len(c.docs) >= documentCacheSize {
		clear(c.docs)
	}
	c.docs[key] = d
	c.mu.Unlock()
	return d, nil
}

// decision is the outcome of one evaluation for one application.
type decision struct {
	app           adminapi.Application
	appFound      bool
	policyID      string
	policyVersion int
	result        policy.Result
	reason        string // empty on allow
	// requestID maps the temporary grants passed to the engine to their
	// access requests (ADR-0069).
	requestID map[string]string
}

// dependsOn returns the temporary grant an allow depends on, or nil
// (api/spec/policy-evaluation.md section 4.4).
func (d decision) dependsOn() *policy.TemporaryGrant {
	if d.reason != "" || !d.result.DependsOnTemporaryGrant {
		return nil
	}
	return d.result.TemporaryGrant
}

// decideOpts adjusts one evaluation.
type decideOpts struct {
	// decisionID names the webhook calls; empty generates one.
	decisionID string
	// noCalls starts no webhook call (eligibility checks of ADR-0069).
	noCalls bool
	// exclude names temporary grants to evaluate as if they did not exist:
	// grants found revoked or ended when a dependent grant was recorded
	// (section 4.4).
	exclude map[string]bool
	// policy is the application's policy read concurrently with the
	// application (ADR-0089 decision 6); used only when it is the policy
	// the application names, otherwise the policy is read again.
	policy *PolicyRecord
}

func denyReason(reason string) edgev1.DenyReason {
	switch reason {
	case policy.ReasonPolicyDenied:
		return edgev1.DenyReason_DENY_REASON_POLICY_DENIED
	case policy.ReasonSecondFactorRequired:
		return edgev1.DenyReason_DENY_REASON_SECOND_FACTOR_REQUIRED
	case policy.ReasonPending:
		return edgev1.DenyReason_DENY_REASON_PENDING
	case policy.ReasonNoPolicy:
		return edgev1.DenyReason_DENY_REASON_NO_POLICY
	case policy.ReasonPolicyInvalid:
		return edgev1.DenyReason_DENY_REASON_POLICY_INVALID
	case policy.ReasonApplicationDisabled:
		return edgev1.DenyReason_DENY_REASON_APPLICATION_DISABLED
	case policy.ReasonContextChanged:
		return edgev1.DenyReason_DENY_REASON_CONTEXT_CHANGED
	}
	return edgev1.DenyReason_DENY_REASON_ERROR
}

// resolveSession calls WS2 and maps its errors to UNAUTHENTICATED, as the
// AccessService contract requires for an invalid session.
func (p *PDP) resolveSession(ctx context.Context, token string, rc *edgev1.RequestContext) (*edgev1.GetSessionResponse, error) {
	if token == "" {
		return nil, status.Error(codes.Unauthenticated, "session token required")
	}
	resp, err := p.sessions.GetSession(ctx, &edgev1.GetSessionRequest{SessionToken: token, Context: rc, Touch: false})
	if err != nil {
		return nil, sessionError(err)
	}
	if resp.GetSession().GetUser() == nil || resp.GetSession().GetSessionId() == "" {
		return nil, status.Error(codes.Unauthenticated, "invalid session")
	}
	return resp, nil
}

// sessionError maps a GetSession error: a rejected session is
// UNAUTHENTICATED, anything else means the session service could not answer
// and is UNAVAILABLE, so a slow WS2 does not send users back to login.
func sessionError(err error) error {
	switch status.Code(err) {
	case codes.Unauthenticated, codes.NotFound, codes.PermissionDenied, codes.InvalidArgument, codes.FailedPrecondition:
		return status.Error(codes.Unauthenticated, "invalid session")
	}
	return status.Error(codes.Unavailable, "session service unavailable")
}

// storeResolver loads sub-policies from the store for policy.Compile and
// applies the rules of policy-evaluation.md section 5: only enabled
// policies of kind sub-policy resolve.
type storeResolver struct {
	ctx   context.Context
	store Store
	docs  *documentCache
	cache map[string]*policy.Document
	err   error
	loads int
}

func (r *storeResolver) SubPolicy(id string) (*policy.Document, bool) {
	if d, ok := r.cache[id]; ok {
		return d, d != nil
	}
	r.loads++
	if r.loads > 256 { // far above any valid tree of depth 8
		r.cache[id] = nil
		return nil, false
	}
	rec, err := r.store.GetPolicy(r.ctx, id)
	if err != nil && !errors.Is(err, contracts.ErrNotFound) {
		r.err = err
	}
	var d *policy.Document
	if err == nil && rec.Enabled && rec.Kind == KindSubPolicy {
		d, _ = r.docs.parse(rec)
	}
	r.cache[id] = d
	return d, d != nil
}

func newStoreResolver(ctx context.Context, s Store) *storeResolver {
	return &storeResolver{ctx: ctx, store: s, cache: map[string]*policy.Document{}}
}

// subject builds the policy subject from a WS2 session. Group rules match
// group IDs as the identity provider sends them (external_id).
func subject(s *edgev1.Session) policy.Subject {
	sub := policy.Subject{IDP: s.GetUser().GetIdpId(), Subject: s.GetUser().GetSubject(), AMR: s.GetAmr()}
	for _, g := range s.GetGroups() {
		sub.Groups = append(sub.Groups, g.GetExternalId())
	}
	if s.GetAcr() != "" {
		acr := s.GetAcr()
		sub.ACR = &acr
	}
	return sub
}

// clientAddr parses the client IP of a request context; the zero Addr when
// absent or invalid.
func clientAddr(rc *edgev1.RequestContext) netip.Addr {
	a, err := netip.ParseAddr(rc.GetClientIp())
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap().WithZone("")
}

// decide evaluates the application's policy for the session at time now,
// reading cached webhook verdicts and starting the webhook calls the result
// depends on (section 7.4 items 3 and 4). decisionID names the calls; empty
// generates one. Errors are infrastructure failures; every policy outcome
// is a decision.
func (p *PDP) decide(ctx context.Context, app adminapi.Application, sess *edgev1.Session, rc *edgev1.RequestContext, now time.Time, opts decideOpts) (decision, error) {
	d := decision{app: app, appFound: true}
	if !app.Enabled {
		d.reason = policy.ReasonApplicationDisabled
		return d, nil
	}
	if app.PolicyId == nil {
		d.result, d.reason = policy.NoPolicy(), policy.ReasonNoPolicy
		return d, nil
	}
	d.policyID = app.PolicyId.String()
	var rec PolicyRecord
	var err error
	if opts.policy != nil && opts.policy.ID == d.policyID {
		rec = *opts.policy
	} else {
		rec, err = p.store.GetPolicy(ctx, d.policyID)
	}
	if errors.Is(err, contracts.ErrNotFound) {
		d.result, d.reason = policy.NoPolicy(), policy.ReasonNoPolicy
		return d, nil
	}
	if err != nil {
		return d, err
	}
	d.policyVersion = rec.Version
	if !rec.Enabled || rec.Kind != KindPolicy {
		d.result = policy.Invalid(fmt.Errorf("policy %s is disabled or not of kind policy", rec.ID))
		d.reason = policy.ReasonPolicyInvalid
		return d, nil
	}
	doc, err := p.docs.parse(rec)
	if err != nil {
		d.result, d.reason = policy.Invalid(err), policy.ReasonPolicyInvalid
		return d, nil
	}
	res := newStoreResolver(ctx, p.store)
	res.docs = p.docs
	compiled, cerr := policy.Compile(doc, res)
	if res.err != nil {
		return d, res.err
	}
	if cerr != nil {
		d.result, d.reason = policy.Invalid(cerr), policy.ReasonPolicyInvalid
		return d, nil
	}
	in := policy.Input{Time: now, Subject: subject(sess), Client: p.enrich.requestClient(rc)}
	// The user's unrevoked temporary grants for this application, read
	// only when the policy has a temporary_access rule (ADR-0069).
	if compiled.HasTemporaryAccess() && p.temp != nil {
		refs, err := p.temp.temporaryGrants(ctx, sess.GetUser().GetUserId(), d.policyAppID(), now)
		if err != nil {
			return d, err
		}
		for _, r := range refs {
			if opts.exclude[r.grant.ID] {
				continue
			}
			in.TemporaryGrants = append(in.TemporaryGrants, r.grant)
			if d.requestID == nil {
				d.requestID = map[string]string{}
			}
			d.requestID[r.grant.ID] = r.requestID
		}
	}
	eps := compiled.Endpoints()
	var call callInput
	if len(eps) > 0 && p.webhooks != nil {
		// The cache key covers every input the call sends that the
		// external system can decide on (issue #273).
		call = newCallInput(opts.decisionID, sess, app, in.Client, rc.GetUserAgent(), now)
		if in.Webhooks, err = p.webhooks.verdicts(ctx, call, eps, !opts.noCalls); err != nil {
			return d, err
		}
	}
	d.result = compiled.Evaluate(in)
	d.reason = d.result.Reason
	if len(d.result.WebhookCalls) > 0 && p.webhooks != nil && !opts.noCalls {
		call.endpoints = d.result.WebhookCalls
		p.webhooks.start(ctx, call)
	}
	return d, nil
}

// policyAppID is the ID of the decided application.
func (d decision) policyAppID() string { return optID(d.app.Id) }

func launchURL(app adminapi.Application) string {
	host := deref(app.Hostname)
	switch app.Protocol {
	case adminapi.ApplicationProtocolHttp, adminapi.ApplicationProtocolHttps:
		return "https://" + host + "/"
	}
	// Remote applications open from the portal (IF-7); the base domain is
	// the hostname without its first label (FR-ACC-02).
	base := host
	if i := strings.IndexByte(host, '.'); i >= 0 {
		base = host[i+1:]
	}
	return "wss://portal." + base + "/remote/v1/connect?application=" + optID(app.Id)
}

func protocolOf(app adminapi.Application) commonv1.ApplicationProtocol {
	v, ok := commonv1.ApplicationProtocol_value["APPLICATION_PROTOCOL_"+strings.ToUpper(string(app.Protocol))]
	if !ok {
		return commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_UNSPECIFIED
	}
	return commonv1.ApplicationProtocol(v)
}

func recordingMode(app adminapi.Application) edgev1.RecordingMode {
	if app.Remote == nil || app.Remote.Recording == nil || app.Remote.Recording.Mode == nil {
		return edgev1.RecordingMode_RECORDING_MODE_OFF
	}
	v, ok := edgev1.RecordingMode_value["RECORDING_MODE_"+strings.ToUpper(string(*app.Remote.Recording.Mode))]
	if !ok {
		return edgev1.RecordingMode_RECORDING_MODE_OFF
	}
	return edgev1.RecordingMode(v)
}

func flagsOf(app adminapi.Application) grant.Flags {
	var f grant.Flags
	if r := app.Remote; r != nil {
		f.Clipboard = r.Clipboard != nil && *r.Clipboard
		f.FileTransfer = r.FileTransfer != nil && *r.FileTransfer
	}
	return f
}

// ListApplications implements AccessService: only allowed applications,
// sorted by name (FR-ACC-04, FR-POL-01).
func (p *PDP) ListApplications(ctx context.Context, req *edgev1.ListApplicationsRequest) (*edgev1.ListApplicationsResponse, error) {
	sr, err := p.resolveSession(ctx, req.GetSessionToken(), req.GetContext())
	if err != nil {
		return nil, err
	}
	now := p.now()
	out := &edgev1.ListApplicationsResponse{}
	opts := contracts.ListOptions{Limit: 200}
	for {
		page, err := p.applications.ListApplications(ctx, opts)
		if err != nil {
			return nil, status.Error(codes.Unavailable, "applications unavailable")
		}
		for _, app := range page.Items {
			d, err := p.decide(ctx, app, sr.GetSession(), req.GetContext(), now, decideOpts{})
			if err != nil {
				return nil, status.Error(codes.Unavailable, "policy store unavailable")
			}
			if d.reason != "" {
				continue
			}
			pa := &edgev1.PortalApplication{
				ApplicationId: optID(app.Id), Name: app.Name, Protocol: protocolOf(app),
				LaunchUrl: launchURL(app), RecordingMode: recordingMode(app),
			}
			if tg := d.dependsOn(); tg != nil {
				// The launcher shows when access ends (ADR-0069 decision 8).
				pa.TemporaryAccessUntil = timestamppb.New(tg.NotAfter)
			}
			if app.Description != nil {
				pa.Description = *app.Description
			}
			out.Applications = append(out.Applications, pa)
		}
		if page.NextCursor == "" {
			break
		}
		opts.Cursor = page.NextCursor
	}
	slices.SortStableFunc(out.Applications, func(a, b *edgev1.PortalApplication) int {
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return strings.Compare(a.ApplicationId, b.ApplicationId)
	})
	return out, nil
}

// Authorize implements AccessService (flow A steps 5 and 6).
func (p *PDP) Authorize(ctx context.Context, req *edgev1.AuthorizeRequest) (*edgev1.AuthorizeResponse, error) {
	if !resourceIDPattern.MatchString(req.GetApplicationId()) {
		return nil, status.Error(codes.InvalidArgument, "application_id must be a resource ID")
	}
	dec, rp, err := p.authorize(ctx, req.GetSessionToken(), req.GetApplicationId(), req.GetContext(), nil)
	if err != nil {
		return nil, err
	}
	return &edgev1.AuthorizeResponse{Decision: dec, RemoteParameters: rp}, nil
}

// RenewGrant implements AccessService: a full re-evaluation with fresh
// context (section 7.5, FR-POL-04).
func (p *PDP) RenewGrant(ctx context.Context, req *edgev1.RenewGrantRequest) (*edgev1.RenewGrantResponse, error) {
	if !resourceIDPattern.MatchString(req.GetApplicationId()) {
		return nil, status.Error(codes.InvalidArgument, "application_id must be a resource ID")
	}
	if !resourceIDPattern.MatchString(req.GetPreviousJti()) {
		return nil, status.Error(codes.InvalidArgument, "previous_jti must be a grant ID")
	}
	jti := req.GetPreviousJti()
	dec, rp, err := p.authorize(ctx, req.GetSessionToken(), req.GetApplicationId(), req.GetContext(), &jti)
	if err != nil {
		return nil, err
	}
	return &edgev1.RenewGrantResponse{Decision: dec, RemoteParameters: rp}, nil
}

// authorize decides, issues the grant on allow and audits the decision
// (FR-AUD-01). previousJTI is set for renewals. For an allowed remote
// application it also returns the signed connection parameters bound to
// the grant (IF-3); when they cannot be built the decision denies.
func (p *PDP) authorize(ctx context.Context, token, appID string, rc *edgev1.RequestContext, previousJTI *string) (*edgev1.Decision, *commonv1.SignedMessage, error) {
	// iat is the time the decision's inputs are read (access-grant.md
	// section 2), so take it before reading the session and policy.
	started := time.Now()
	readAt := p.now().UTC().Truncate(time.Second)
	// The session and the application are independent reads, so they run
	// concurrently and cost one round trip of latency (ADR-0089 decision
	// 6).
	var (
		app       adminapi.Application
		decidedAt time.Time
		appErr    error
		appRead   = make(chan struct{})
		// Times of the concurrent reads (phases session and read).
		appTime, polTime, sessTime time.Duration
	)
	// The policy assigned to the application is read concurrently too
	// when the store can (PGStore); decide reads it again when the
	// application turns out to name another one.
	var (
		pol     *PolicyRecord
		polRead = make(chan struct{})
	)
	if token != "" {
		go func() {
			defer close(appRead)
			t0 := time.Now()
			app, decidedAt, appErr = p.applicationAt(ctx, appID)
			appTime = time.Since(t0)
		}()
	} else {
		close(appRead)
	}
	if token != "" && p.appPolicies != nil {
		go func() {
			defer close(polRead)
			t0 := time.Now()
			if r, err := p.appPolicies.applicationPolicy(ctx, appID); err == nil {
				pol = &r
			}
			polTime = time.Since(t0)
		}()
	} else {
		close(polRead)
	}
	t0 := time.Now()
	sr, err := p.resolveSession(ctx, token, rc)
	sessTime = time.Since(t0)
	<-appRead
	<-polRead
	if err != nil {
		return nil, nil, err
	}
	sess := sr.GetSession()
	ip := clientAddr(rc)
	rec := decisionRecord{
		at: p.now(), decisionID: newID(), session: sess, reqCtx: rc, applicationID: appID,
		renewal: previousJTI != nil,
	}
	if ip.IsValid() {
		rec.clientIP = ip.String()
	}
	rec.phases.addDuration(phaseSession, sessTime)
	rec.phases.addDuration(phaseRead, max(appTime, polTime))

	// decidedAt is the database clock before the application is read. It
	// is recorded as the grant's issued_at, so a grant issued on a
	// pre-reset read of the application never looks newer than an SSH host
	// key pin reset stamped by the same clock (ADR-0050 decision 5).
	err = appErr
	if errors.Is(err, errClock) {
		return nil, nil, status.Error(codes.Unavailable, "policy store unavailable")
	}
	appFound := true
	switch {
	case errors.Is(err, contracts.ErrNotFound):
		appFound = false
	case err != nil:
		return nil, nil, status.Error(codes.Unavailable, "applications unavailable")
	default:
		rec.appHostname = deref(app.Hostname)
	}

	var out *edgev1.Decision
	var params *commonv1.SignedMessage
	// A decision that depends on a temporary grant is repeated as if the
	// grant did not exist when the grant turns out to be revoked or ended
	// while the dependent IF-5 grant is recorded, or when the capped expiry
	// is not after iat (api/spec/policy-evaluation.md section 4.4).
	exclude := map[string]bool{}
	for attempt := 0; ; attempt++ {
		d := decision{result: policy.NoPolicy(), reason: policy.ReasonNoPolicy}
		if appFound {
			opts := decideOpts{decisionID: rec.decisionID, exclude: exclude}
			if attempt == 0 {
				opts.policy = pol
			}
			t0 := time.Now()
			d, err = p.decide(ctx, app, sess, rc, readAt, opts)
			rec.phases.add(phaseEvaluate, t0)
			if err != nil {
				return nil, nil, status.Error(codes.Unavailable, "policy store unavailable")
			}
		}
		var ctxHash string
		if d.reason == "" {
			if !ip.IsValid() {
				d.reason = policy.ReasonError // no client IP, no context binding
			} else if ctxHash, err = grant.ContextHash(ip.String(), rc.GetUserAgent()); err != nil {
				d.reason = policy.ReasonError
			}
		}
		if d.reason == "" && previousJTI != nil {
			t0 := time.Now()
			prev, err := p.store.GetGrant(ctx, *previousJTI)
			rec.phases.add(phasePreviousGrant, t0)
			switch {
			case errors.Is(err, contracts.ErrNotFound):
				d.reason = policy.ReasonError
			case err != nil:
				return nil, nil, status.Error(codes.Unavailable, "policy store unavailable")
			case prev.SessionID != sess.GetSessionId() || prev.ApplicationID != appID:
				d.reason = policy.ReasonError
			case prev.Ctx != ctxHash:
				d.reason = policy.ReasonContextChanged
			}
		}
		rec.policyID, rec.policyVersion, rec.result, rec.reason = d.policyID, d.policyVersion, d.result, d.reason
		rec.temporaryGrantID = ""
		if d.reason != "" {
			out = denial(rec.decisionID, d.reason)
			break
		}
		g, retry, err := p.issue(ctx, d, sess, &rec, ctxHash, readAt, decidedAt)
		if retry {
			if tg := d.dependsOn(); tg != nil && attempt < maxTemporaryRetries {
				exclude[tg.ID] = true
				continue
			}
			err = errors.New("temporary grant changed during the decision")
		}
		if err == nil && isRemote(d.app) {
			var warnings []string
			params, warnings, err = p.remote.parameters(ctx, d.app, g)
			for _, w := range warnings {
				p.log.WarnContext(ctx, "remote connection parameters: "+w, "application_id", appID, "grant_jti", g.GetJti())
			}
			if err != nil {
				err = fmt.Errorf("remote connection parameters: %w", err)
			}
		}
		if err != nil {
			p.log.ErrorContext(ctx, "issue grant", "err", err, "application_id", appID)
			rec.reason, rec.temporaryGrantID, rec.pendingGrant = policy.ReasonError, "", nil
			out, params = denial(rec.decisionID, policy.ReasonError), nil
		} else {
			rec.grantJTI = g.Jti
			out = &edgev1.Decision{Outcome: &edgev1.Decision_Grant{Grant: g}}
		}
		break
	}

	ar, err := rec.record()
	persisted := time.Now()
	if err == nil {
		if rec.pendingGrant != nil {
			// The grant's record commits with the decision's audit event
			// (ADR-0089 decision 5).
			err = p.grouped.appendWithGrant(ctx, ar, *rec.pendingGrant)
			if err == nil && p.metrics != nil {
				p.metrics.grantsIssued.Inc()
			}
		} else {
			err = p.audit.Append(ctx, []*commonv1.AuditRecord{ar})
		}
		rec.phases.add(phasePersist, persisted)
	}
	if err != nil {
		// Without the audit entry the decision must not take effect
		// (FR-AUD-01); the data plane retries.
		p.log.ErrorContext(ctx, "audit decision", "err", err, "decision_id", rec.decisionID)
		return nil, nil, status.Error(codes.Unavailable, "audit store unavailable")
	}
	if p.metrics != nil {
		p.metrics.decision(rec.reason)
		p.metrics.decisionDuration.Observe(time.Since(started).Seconds())
		p.metrics.observePhases(&rec.phases)
	}
	p.log.InfoContext(ctx, "access decision", "decision_id", rec.decisionID, "application_id", appID,
		"session_id", sess.GetSessionId(), "allowed", rec.reason == "", "reason", rec.reason, "request_id", rc.GetRequestId())
	return out, params, nil
}

// errClock reports that the database clock could not be read.
var errClock = errors.New("policy: database clock unavailable")

// applicationClock is WS1's application reader that also returns a
// database clock reading taken before the application is read, in the
// same statement (adminapi.Reader, ADR-0089 decision 3).
type applicationClock interface {
	GetApplicationAt(ctx context.Context, id string) (adminapi.Application, time.Time, error)
}

// applicationAt reads the application and the database clock before it
// (ADR-0050 decision 5): in one statement when the reader offers it,
// otherwise with Store.Clock first. A clock failure is errClock.
func (p *PDP) applicationAt(ctx context.Context, appID string) (adminapi.Application, time.Time, error) {
	if r, ok := p.applications.(applicationClock); ok {
		return r.GetApplicationAt(ctx, appID)
	}
	at, err := p.store.Clock(ctx)
	if err != nil {
		return adminapi.Application{}, at, errClock
	}
	app, err := p.applications.GetApplication(ctx, appID)
	return app, at, err
}

// groupedAuditSink is WS9's audit store, which runs statements in the
// transaction that stores the audit records (audit.Store.AppendWith).
type groupedAuditSink interface {
	AppendWith(ctx context.Context, records []*commonv1.AuditRecord, writes *pgx.Batch) error
}

// grantStatement is the store that can give its grant insert as a
// statement (PGStore).
type grantStatement interface {
	insertGrantStatement(g GrantRecord) (string, []any)
}

// groupedGrants records an issued grant in the transaction of the
// decision's audit event, so that a decision commits once (ADR-0089
// decision 5). The zero value is off.
type groupedGrants struct {
	sink  groupedAuditSink
	store grantStatement
}

// newGroupedGrants turns grouped recording on when the audit sink and
// the store support it.
func newGroupedGrants(sink contracts.AuditSink, st Store) groupedGrants {
	gs, ok1 := sink.(groupedAuditSink)
	ss, ok2 := st.(grantStatement)
	if !ok1 || !ok2 {
		return groupedGrants{}
	}
	return groupedGrants{sink: gs, store: ss}
}

func (g groupedGrants) ok() bool { return g.sink != nil }

func (g groupedGrants) appendWithGrant(ctx context.Context, ar *commonv1.AuditRecord, gr GrantRecord) error {
	sql, args := g.store.insertGrantStatement(gr)
	b := &pgx.Batch{}
	b.Queue(sql, args...)
	return g.sink.AppendWith(ctx, []*commonv1.AuditRecord{ar}, b)
}

func denial(decisionID, reason string) *edgev1.Decision {
	dn := &edgev1.Denial{Reason: denyReason(reason), DecisionId: decisionID}
	if reason == policy.ReasonPending {
		dn.RetryAfter = durationpb.New(pendingRetry)
	}
	return &edgev1.Decision{Outcome: &edgev1.Decision_Denial{Denial: dn}}
}

// maxTemporaryRetries bounds how often a decision is repeated without a
// temporary grant that changed while it was being recorded.
const maxTemporaryRetries = 4

// issue signs and records a grant (IF-5). decidedAt is the database clock
// read before the decision read the application (Store.Clock).
//
// For an allow that depends on a temporary grant (section 4.4 of
// policy-evaluation.md, ADR-0069 decisions 6 and 7) the expiry is capped at
// the grant's end in whole seconds, the degraded grace so that exp + dgr
// does not pass it, a capped grant gets renew_after = exp, and the IF-5
// grant is recorded with the temporary grant under a FOR SHARE lock. retry
// reports that the decision must be repeated as if the temporary grant did
// not exist: the capped expiry is not after iat, or the grant was revoked
// or ended before the record committed.
func (p *PDP) issue(ctx context.Context, d decision, sess *edgev1.Session, rec *decisionRecord, ctxHash string, iat, decidedAt time.Time) (g *edgev1.AccessGrant, retry bool, err error) {
	app := d.app
	exp, dgr := iat.Add(grant.Lifetime), p.grace(ctx)
	tg := d.dependsOn()
	capped := false
	if tg != nil {
		if end := tg.NotAfter.Truncate(time.Second); end.Before(exp) {
			exp, capped = end, true
		}
		if !exp.After(iat) {
			return nil, true, nil
		}
		if rest := tg.NotAfter.Sub(exp).Truncate(time.Second); *dgr > rest {
			dgr = &rest
		}
	}
	c := grant.Claims{
		JTI: newID(), SID: sess.GetSessionId(), Sub: sess.GetUser().GetUserId(), App: optID(app.Id), CG: app.RayGroupId.String(),
		IAT: iat, EXP: exp, Ctx: ctxHash, Flags: flagsOf(app), DGR: dgr,
	}
	payload, err := grant.Payload(c)
	if err != nil {
		return nil, false, err
	}
	signed := time.Now()
	token, kid, err := p.signer.SignGrant(ctx, payload)
	rec.phases.add(phaseSign, signed)
	if err != nil {
		return nil, false, fmt.Errorf("sign grant: %w", err)
	}
	if !strings.HasPrefix(token, grant.Header) || kid == "" {
		return nil, false, errors.New("sign grant: signer returned no v4.public token or key ID")
	}
	gr := GrantRecord{
		JTI: c.JTI, SessionID: c.SID, UserID: c.Sub, ApplicationID: c.App, RayGroupID: c.CG,
		Ctx: c.Ctx, IssuedAt: c.IAT, ExpiresAt: c.EXP, DecidedAt: decidedAt,
		IDPID: sess.GetUser().GetIdpId(), Subject: sess.GetUser().GetSubject(),
	}
	if tg == nil && p.grouped.ok() {
		// Recorded with the audit event of the decision (authorize).
		rec.pendingGrant = &gr
	} else if tg == nil {
		t0 := time.Now()
		err := p.store.InsertGrant(ctx, gr)
		rec.phases.add(phasePersist, t0)
		if err != nil {
			return nil, false, err
		}
	} else {
		if p.temp == nil {
			return nil, false, errors.New("temporary grant without a temporary access store")
		}
		use, err := rec.grantUse(tg.ID, d.requestID[tg.ID], c.JTI)
		if err != nil {
			return nil, false, err
		}
		t0 := time.Now()
		ok, err := p.temp.insertDependentGrant(ctx, gr, tg.ID, p.now, use)
		rec.phases.add(phasePersist, t0)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			return nil, true, nil
		}
		rec.temporaryGrantID = tg.ID
	}
	if p.metrics != nil && rec.pendingGrant == nil {
		p.metrics.grantsIssued.Inc()
	}
	return &edgev1.AccessGrant{
		Token: token, Jti: c.JTI, ApplicationId: c.App, RayGroupId: c.CG,
		IssuedAt: timestamppb.New(c.IAT), ExpiresAt: timestamppb.New(c.EXP),
		RenewAfter: timestamppb.New(p.renewAfter(c.IAT, c.EXP, capped)),
		Flags:      &commonv1.GrantFlags{Clipboard: c.Flags.Clipboard, FileTransfer: c.Flags.FileTransfer},
	}, false, nil
}

// renewAfter is the Edge API renew_after of a grant (access-grant.md
// sections 2.3 and 4, ADR-0090 decision 1). A capped grant is renewed at
// most once, at its end, so its renew_after is exp. Any other grant gets a
// random time in (exp - renewBefore - renewJitter, exp - renewBefore],
// never before iat: the data plane renews it at the latest renewBefore
// before expiry, and grants issued in the same second spread their
// renewals over renewJitter instead of coming back as one burst.
func (p *PDP) renewAfter(iat, exp time.Time, capped bool) time.Time {
	if capped {
		return exp
	}
	j := p.jitter
	if j == nil {
		j = func(n time.Duration) time.Duration { return rand.N(n) } // #nosec G404 -- renewal jitter, not security relevant.
	}
	d := j(renewJitter)
	if d < 0 || d >= renewJitter {
		d = 0
	}
	at := exp.Add(-renewBefore - d)
	if at.Before(iat) {
		at = iat
	}
	return at
}

// WatchRevocations implements AccessService (section 7.5, FR-POL-07).
func (p *PDP) WatchRevocations(req *edgev1.WatchRevocationsRequest, stream edgev1.AccessService_WatchRevocationsServer) error {
	err := p.revocations.Watch(stream.Context(), stream.Send)
	if err != nil && stream.Context().Err() == nil {
		p.log.ErrorContext(stream.Context(), "revocation stream", "err", err)
		return status.Error(codes.Unavailable, "revocation stream failed")
	}
	return nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// grace returns the dgr claim for a grant issued now: the current
// grant_degraded_grace setting, or 0 with a warning when the setting is
// not whole seconds from 0 to 300 (ADR-0042).
func (p *PDP) grace(ctx context.Context) *time.Duration {
	d := p.degradedGrace()
	if d < 0 || d > grant.MaxDegradedGrace || d%time.Second != 0 {
		p.log.WarnContext(ctx, "grant_degraded_grace out of range; issuing dgr 0", "value", d.String())
		d = 0
	}
	return &d
}
