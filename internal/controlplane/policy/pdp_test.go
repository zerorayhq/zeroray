package policy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/contracts/contracttest"
	"github.com/zerorayhq/zeroray/internal/contracts/protocheck"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// serve starts the PDP on an in-memory gRPC connection.
func serve(t *testing.T, h *harness) *grpc.ClientConn {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	edgev1.RegisterAccessServiceServer(srv, h.svc.Access())
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func (h *harness) seedExamples(t *testing.T) {
	t.Helper()
	h.sessions.put(exToken, exampleSession(t))
	pid := h.createPolicy(t, "Operations", KindPolicy, groupRule("grp-ops"))
	h.apps.put(app(exApp, "crm", pid))
	ctxHash, err := grant.ContextHash(exIP, exUA)
	if err != nil {
		t.Fatal(err)
	}
	now := h.clock.Now()
	if err := h.store.InsertGrant(context.Background(), GrantRecord{
		JTI: exPrevJTI, SessionID: exampleSession(t).SessionId, UserID: exampleSession(t).User.UserId,
		ApplicationID: exApp, RayGroupID: exGroup, Ctx: ctxHash, IssuedAt: now, ExpiresAt: now.Add(grant.Lifetime),
	}); err != nil {
		t.Fatal(err)
	}
}

// TestAccessServiceContract runs the IF-2 contract suite against the real
// AccessService with seeded example data (FR-ACC-04, FR-POL-04, FR-POL-07).
func TestAccessServiceContract(t *testing.T) {
	h := newHarness(t, nil)
	h.seedExamples(t)
	conn := serve(t, h)
	var skip []string
	for _, svc := range protocheck.EdgeServices {
		if svc == "zeroray.edge.v1.AccessService" {
			continue
		}
		d, err := protoregistry.GlobalFiles.FindDescriptorByName(svc)
		if err != nil {
			t.Fatal(err)
		}
		ms := d.(protoreflect.ServiceDescriptor).Methods()
		for i := range ms.Len() {
			skip = append(skip, fmt.Sprintf("/%s/%s", svc, ms.Get(i).Name())) // other workstreams' services
		}
	}
	contracttest.RunEdge(t, contracttest.EdgeTarget{
		Conn: conn,
		Skip: skip,
		RequireOK: []string{
			edgev1.AccessService_ListApplications_FullMethodName,
			edgev1.AccessService_Authorize_FullMethodName,
			edgev1.AccessService_RenewGrant_FullMethodName,
			edgev1.AccessService_WatchRevocations_FullMethodName,
		},
	})
}

func authorize(t *testing.T, c edgev1.AccessServiceClient, token, appID string) *edgev1.Decision {
	t.Helper()
	r, err := c.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: token, ApplicationId: appID, Context: reqCtx()})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	return r.Decision
}

func newAppID() string { return uuid.Must(uuid.NewV7()).String() }

// TestDecisions covers FR-POL-01 (default deny: no policy, disabled policy,
// missing sub-policy, reference cycle, unknown or disabled application),
// FR-POL-02 (user and group rules), FR-ACC-04 (only allowed applications are
// listed) and FR-AUD-01 (every allow and deny is audited with its trace).
func TestDecisions(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	h.sessions.put("tok-alice", session("0193a6f0-0000-7000-8000-00000000d001", "0193a6f0-0000-7000-8000-00000000e001", "grp-ops"))
	h.sessions.put("tok-bob", session("0193a6f0-0000-7000-8000-00000000d002", "0193a6f0-0000-7000-8000-00000000e002", "grp-sales"))

	ops := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
	bobOnly := h.createPolicy(t, "Bob", KindPolicy, userRule("subject-0193a6f0-0000-7000-8000-00000000e002"))
	sub := h.createPolicy(t, "Ops sub", KindSubPolicy, groupRule("grp-ops"))
	viaRef := h.createPolicy(t, "Via ref", KindPolicy, `{"ref":"`+sub+`"}`)
	disabled := h.createPolicy(t, "Disabled", KindPolicy, groupRule("grp-ops"))
	rec, _ := h.store.GetPolicy(ctx, disabled)
	rec.Enabled, rec.Revision = false, rec.Revision+1
	if err := h.store.UpdatePolicy(ctx, rec, false, nil); err != nil {
		t.Fatal(err)
	}
	// Invalid sets cannot be saved through the API; write them directly, as
	// a later change of a referenced sub-policy could leave them behind.
	missing, cyc1, cyc2 := newAppID(), newAppID(), newAppID()
	now := h.clock.Now()
	for id, root := range map[string]string{
		missing: `{"ref":"0193a3e5-6c1e-7a40-9b6e-2f1c4d5effff"}`,
		cyc1:    `{"ref":"` + cyc2 + `"}`,
		cyc2:    `{"all":[` + groupRule("grp-ops") + `,{"ref":"` + cyc1 + `"}]}`,
	} {
		kind := KindPolicy
		if id == cyc2 {
			kind = KindSubPolicy
		}
		if err := h.store.CreatePolicy(ctx, PolicyRecord{ID: id, Name: "raw " + id, Kind: kind, Enabled: true, Version: 1, Revision: 1,
			Document: []byte(`{"schema":"zeroray.policy/v1","root":` + root + `}`), CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	// cyc1 must itself be referable for the cycle: make it a sub-policy and
	// point a policy at it.
	r1, _ := h.store.GetPolicy(ctx, cyc1)
	r1.Kind, r1.Revision = KindSubPolicy, r1.Revision+1
	_ = h.store.UpdatePolicy(ctx, r1, false, nil)
	cycle := newAppID()
	_ = h.store.CreatePolicy(ctx, PolicyRecord{ID: cycle, Name: "cycle", Kind: KindPolicy, Enabled: true, Version: 1, Revision: 1,
		Document: []byte(`{"schema":"zeroray.policy/v1","root":{"ref":"` + cyc1 + `"}}`), CreatedAt: now, UpdatedAt: now})

	apps := map[string]string{ // name -> application ID
		"a-ops": newAppID(), "b-bob": newAppID(), "c-ref": newAppID(), "d-nopolicy": newAppID(), "e-disabled-policy": newAppID(),
		"f-missing-sub": newAppID(), "g-cycle": newAppID(), "h-disabled-app": newAppID(), "i-dangling": newAppID(),
	}
	policyOf := map[string]string{"a-ops": ops, "b-bob": bobOnly, "c-ref": viaRef, "e-disabled-policy": disabled,
		"f-missing-sub": missing, "g-cycle": cycle, "h-disabled-app": ops, "i-dangling": "0193a3e5-6c1e-7a40-9b6e-2f1c4d5eeeee"}
	for name, id := range apps {
		a := app(id, name, policyOf[name])
		if name == "h-disabled-app" {
			a.Enabled = false
		}
		h.apps.put(a)
	}
	c := edgev1.NewAccessServiceClient(serve(t, h))

	want := map[string]map[string]edgev1.DenyReason{ // token -> app -> reason (UNSPECIFIED = allow)
		"tok-alice": {
			"a-ops": 0, "b-bob": edgev1.DenyReason_DENY_REASON_POLICY_DENIED, "c-ref": 0,
			"d-nopolicy": edgev1.DenyReason_DENY_REASON_NO_POLICY, "e-disabled-policy": edgev1.DenyReason_DENY_REASON_POLICY_INVALID,
			"f-missing-sub": edgev1.DenyReason_DENY_REASON_POLICY_INVALID, "g-cycle": edgev1.DenyReason_DENY_REASON_POLICY_INVALID,
			"h-disabled-app": edgev1.DenyReason_DENY_REASON_APPLICATION_DISABLED, "i-dangling": edgev1.DenyReason_DENY_REASON_NO_POLICY,
		},
		"tok-bob": {
			"a-ops": edgev1.DenyReason_DENY_REASON_POLICY_DENIED, "b-bob": 0, "c-ref": edgev1.DenyReason_DENY_REASON_POLICY_DENIED,
		},
	}
	decisions := 0
	for token, cases := range want {
		var allowed []string
		for name, reason := range cases {
			d := authorize(t, c, token, apps[name])
			decisions++
			if reason == 0 {
				g := d.GetGrant()
				if g == nil {
					t.Errorf("%s %s: denied %v, want allow", token, name, d.GetDenial().GetReason())
					continue
				}
				allowed = append(allowed, name)
				if g.ApplicationId != apps[name] || g.RayGroupId != exGroup || g.ExpiresAt.AsTime().Sub(g.IssuedAt.AsTime()) != grant.Lifetime {
					t.Errorf("%s %s: grant %+v", token, name, g)
				}
			} else if d.GetDenial().GetReason() != reason {
				t.Errorf("%s %s: decision %v, want deny %v", token, name, d, reason)
			} else if d.GetDenial().GetDecisionId() == "" {
				t.Errorf("%s %s: no decision ID", token, name)
			}
		}
		// FR-ACC-04: the launcher lists exactly the allowed applications.
		resp, err := c.ListApplications(ctx, &edgev1.ListApplicationsRequest{SessionToken: token, Context: reqCtx()})
		if err != nil {
			t.Fatal(err)
		}
		var listed []string
		for _, a := range resp.Applications {
			listed = append(listed, a.Name)
			if a.LaunchUrl != "https://"+a.Name+".example.org/" {
				t.Errorf("launch URL %s", a.LaunchUrl)
			}
		}
		slices.Sort(allowed)
		if !slices.Equal(listed, allowed) {
			t.Errorf("%s: listed %v, want %v", token, listed, allowed)
		}
	}

	// FR-AUD-01: one IF-8 entry per decision, with decision ID and trace.
	events := h.audit.all()
	if len(events) != decisions {
		t.Fatalf("%d audit events for %d decisions", len(events), decisions)
	}
	for _, e := range events {
		d := e["details"].(map[string]any)
		if d["decision_id"] == nil {
			t.Errorf("event without decision_id: %v", e)
		}
		if e["action"] == "allow" && (d["grant_jti"] == nil || d["trace"] == nil) {
			t.Errorf("allow event without grant or trace: %v", e)
		}
		if e["action"] == "deny" && d["reason"] == "policy_denied" && d["trace"] == nil {
			t.Errorf("deny event without trace: %v", e)
		}
	}

	// An unknown application is denied like one without policy, never
	// NOT_FOUND; an unknown session is UNAUTHENTICATED.
	if d := authorize(t, c, "tok-alice", newAppID()); d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_NO_POLICY {
		t.Errorf("unknown application: %v", d)
	}
	_, err := c.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: "nope", ApplicationId: apps["a-ops"], Context: reqCtx()})
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("unknown session: %v", err)
	}
	_, err = c.ListApplications(ctx, &edgev1.ListApplicationsRequest{SessionToken: "", Context: reqCtx()})
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("empty session: %v", err)
	}
}

// TestGrantVerifies checks that issued grants pass the IF-5 verifier with
// the published keys, carry the context hash and flags, and are refused for
// another application (NFR-SEC-03).
func TestGrantVerifies(t *testing.T) {
	h := newHarness(t, nil)
	h.sessions.put(exToken, exampleSession(t))
	pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
	a := app(exApp, "jump", pid)
	a.Protocol = adminapi.ApplicationProtocolRdp
	// Through JSON, so the test does not depend on the generated type of
	// Application.remote.
	if err := json.Unmarshal([]byte(`{"clipboard":true}`), &a.Remote); err != nil {
		t.Fatal(err)
	}
	h.apps.put(a)
	c := edgev1.NewAccessServiceClient(serve(t, h))
	g := authorize(t, c, exToken, exApp).GetGrant()
	if g == nil {
		t.Fatal("denied")
	}
	v := &grant.Verifier{Keys: h.signer.keys(), ExpectedGroup: func(app string) (string, bool) { return exGroup, app == exApp }}
	claims, err := v.Verify(g.Token, h.clock.Now())
	if err != nil {
		t.Fatalf("issued grant rejected: %v", err)
	}
	wantCtx, _ := grant.ContextHash(exIP, exUA)
	if claims.Ctx != wantCtx || !claims.Flags.Clipboard || claims.Flags.FileTransfer || claims.SID != exampleSession(t).SessionId ||
		claims.Sub != exampleSession(t).User.UserId || claims.JTI != g.Jti {
		t.Errorf("claims %+v", claims)
	}
	if ra, exp := g.RenewAfter.AsTime(), g.ExpiresAt.AsTime(); ra.After(exp.Add(-renewBefore)) || !ra.After(exp.Add(-renewBefore-renewJitter)) {
		t.Errorf("renew_after %v, want in (exp-90s, exp-60s] of exp %v", ra, exp)
	}
	stranger := &grant.Verifier{Keys: newFakeSigner(t, h.clock.Now()).keys(), ExpectedGroup: v.ExpectedGroup}
	var rk *grant.RejectError
	if _, err := stranger.Verify(g.Token, h.clock.Now()); !errors.As(err, &rk) || rk.Code != grant.CodeUnknownKey {
		t.Errorf("wrong key: %v", err)
	}
	other := &grant.Verifier{Keys: h.signer.keys(), ExpectedGroup: func(string) (string, bool) { return exGroup, false }}
	var re *grant.RejectError
	if _, err := other.Verify(g.Token, h.clock.Now()); !errors.As(err, &re) || re.Code != grant.CodeApplicationNotAllowed {
		t.Errorf("wrong application: %v", err)
	}
	if _, err := v.Verify(g.Token, h.clock.Now().Add(6*time.Minute)); !errors.As(err, &re) || re.Code != grant.CodeExpired {
		t.Errorf("expired: %v", err)
	}
	// Remote applications list the portal remote session URL.
	resp, _ := c.ListApplications(context.Background(), &edgev1.ListApplicationsRequest{SessionToken: exToken, Context: reqCtx()})
	if len(resp.Applications) != 1 || resp.Applications[0].LaunchUrl != "wss://portal.example.org/remote/v1/connect?application="+exApp {
		t.Errorf("remote launch: %v", resp.Applications)
	}
}

// TestRenewGrant covers section 7.5 and FR-POL-04: renewal re-evaluates, a
// changed client context forces re-authorization, and a grant of another
// session or application is not renewed.
func TestRenewGrant(t *testing.T) {
	h := newHarness(t, nil)
	h.sessions.put(exToken, exampleSession(t))
	h.sessions.put("tok-other", session("0193a6f0-0000-7000-8000-00000000d009", "0193a6f0-0000-7000-8000-00000000e009", "grp-ops"))
	pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
	h.apps.put(app(exApp, "crm", pid))
	c := edgev1.NewAccessServiceClient(serve(t, h))
	ctx := context.Background()
	g := authorize(t, c, exToken, exApp).GetGrant()

	renew := func(token, jti string, rc *edgev1.RequestContext) *edgev1.Decision {
		r, err := c.RenewGrant(ctx, &edgev1.RenewGrantRequest{SessionToken: token, ApplicationId: exApp, PreviousJti: jti, Context: rc})
		if err != nil {
			t.Fatal(err)
		}
		return r.Decision
	}
	h.clock.Add(4 * time.Minute)
	d := renew(exToken, g.Jti, reqCtx())
	if d.GetGrant() == nil || d.GetGrant().Jti == g.Jti || !d.GetGrant().IssuedAt.AsTime().After(g.IssuedAt.AsTime()) {
		t.Fatalf("renewal: %v", d)
	}
	changed := reqCtx()
	changed.ClientIp = "203.0.113.99"
	if d := renew(exToken, g.Jti, changed); d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_CONTEXT_CHANGED {
		t.Errorf("changed IP: %v", d)
	}
	if d := renew("tok-other", g.Jti, reqCtx()); d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_ERROR {
		t.Errorf("foreign grant: %v", d)
	}
	if d := renew(exToken, newAppID(), reqCtx()); d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_ERROR {
		t.Errorf("unknown grant: %v", d)
	}
	// A group change is seen at the next renewal.
	s := exampleSession(t)
	s.Groups = nil
	h.sessions.put(exToken, s)
	if d := renew(exToken, g.Jti, reqCtx()); d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
		t.Errorf("after group removal: %v", d)
	}
	if n := len(h.audit.all()); n != 6 {
		t.Errorf("%d audit events, want 6 (FR-AUD-01)", n)
	}
	for _, e := range h.audit.all()[1:] {
		if e["details"].(map[string]any)["renewal"] != true {
			t.Errorf("renewal not marked: %v", e)
		}
	}
}

// TestAuditFailureFailsClosed: without its audit entry a decision does not
// take effect (FR-AUD-01).
func TestAuditFailureFailsClosed(t *testing.T) {
	h := newHarness(t, nil)
	h.sessions.put(exToken, exampleSession(t))
	pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
	h.apps.put(app(exApp, "crm", pid))
	c := edgev1.NewAccessServiceClient(serve(t, h))
	h.audit.fail = errors.New("audit store down")
	_, err := c.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: exApp, Context: reqCtx()})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("got %v, want Unavailable", err)
	}
	// Infrastructure failures are errors, not decisions.
	h.audit.fail = nil
	h.apps.fail = errors.New("db down")
	_, err = c.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: exApp, Context: reqCtx()})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("got %v, want Unavailable", err)
	}
}

// TestMissingClientIPDenies: without a client IP no context binding is
// possible, so the decision fails closed.
func TestMissingClientIPDenies(t *testing.T) {
	h := newHarness(t, nil)
	h.sessions.put(exToken, exampleSession(t))
	pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
	h.apps.put(app(exApp, "crm", pid))
	c := edgev1.NewAccessServiceClient(serve(t, h))
	r, err := c.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: exApp, Context: &edgev1.RequestContext{}})
	if err != nil || r.Decision.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_ERROR {
		t.Fatalf("%v %v", r, err)
	}
}

// TestRevocationsReachDataPlane: session, user and ray revocations
// and a policy change reach a connected data plane on WatchRevocations
// within 10 seconds, with replay on reconnect (FR-POL-07, section 7.5).
func TestRevocationsReachDataPlane(t *testing.T) {
	h := newHarness(t, nil)
	h.sessions.put(exToken, exampleSession(t))
	pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
	h.apps.put(app(exApp, "crm", pid))
	c := edgev1.NewAccessServiceClient(serve(t, h))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	authorize(t, c, exToken, exApp) // records the session token hash

	stream, err := c.WatchRevocations(ctx, &edgev1.WatchRevocationsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := stream.Recv()
	if err != nil || !first.ReplayComplete || len(first.Revocations) != 0 {
		t.Fatalf("replay: %v %v", first, err)
	}
	recv := func() *edgev1.Revocation {
		t.Helper()
		got := make(chan *edgev1.WatchRevocationsResponse, 1)
		go func() {
			m, err := stream.Recv()
			if err == nil {
				got <- m
			}
		}()
		select {
		case m := <-got:
			if len(m.Revocations) != 1 {
				t.Fatalf("revocations %v", m.Revocations)
			}
			return m.Revocations[0]
		case <-time.After(10 * time.Second):
			t.Fatal("no revocation within 10 seconds (FR-POL-07)")
			return nil
		}
	}

	sid := exampleSession(t).SessionId
	if err := h.svc.Revoker().RevokeSession(ctx, sid, "session_terminated"); err != nil {
		t.Fatal(err)
	}
	r := recv()
	wantHash := sha256.Sum256([]byte(exToken))
	if string(r.GetSessionTokenSha256()) != string(wantHash[:]) || r.SessionId != sid ||
		r.Reason != edgev1.RevocationReason_REVOCATION_REASON_SESSION_TERMINATED ||
		!r.KeepUntil.AsTime().Equal(r.RevokedAt.AsTime().Add(630*time.Second)) || r.RevokedAt.AsTime().Before(h.clock.Now().Add(2*time.Second)) {
		t.Errorf("session revocation %v", r)
	}

	if err := h.svc.Revoker().RevokeUser(ctx, "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a70", "user_changed"); err != nil {
		t.Fatal(err)
	}
	if r := recv(); r.GetUserId() != "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a70" || r.Reason != edgev1.RevocationReason_REVOCATION_REASON_USER_CHANGED {
		t.Errorf("user revocation %v", r)
	}

	// A policy change revokes the grants of its applications (FR-POL-07).
	got, _ := h.svc.AdminHandlers().GetPolicy(ctx, adminapi.GetPolicyRequestObject{Id: uuid.MustParse(pid)})
	cur := got.(adminapi.GetPolicy200JSONResponse)
	upd, err := h.svc.AdminHandlers().UpdatePolicy(ctx, adminapi.UpdatePolicyRequestObject{
		Id: uuid.MustParse(pid), Params: adminapi.UpdatePolicyParams{IfMatch: *cur.Body.Etag},
		Body: &adminapi.PolicyUpdate{Enabled: ptr(false)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := upd.(adminapi.UpdatePolicy200JSONResponse); !ok {
		t.Fatalf("update: %+v", upd)
	}
	if r := recv(); r.GetApplicationId() != exApp || r.Reason != edgev1.RevocationReason_REVOCATION_REASON_POLICY_CHANGED {
		t.Errorf("policy revocation %v", r)
	}

	if err := h.svc.Revoker().RevokeRay(ctx, "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a75", ""); err != nil {
		t.Fatal(err)
	}
	if r := recv(); r.GetRayId() == "" || r.KeepUntil != nil || r.Reason != edgev1.RevocationReason_REVOCATION_REASON_RAY_REVOKED {
		t.Errorf("ray revocation %v", r)
	}

	// A reconnecting data plane gets every revocation in effect, even below
	// its after_sequence: sequences can commit out of order.
	s2, err := c.WatchRevocations(ctx, &edgev1.WatchRevocationsRequest{AfterSequence: 2})
	if err != nil {
		t.Fatal(err)
	}
	active, _ := h.store.ActiveRevocations(ctx, h.clock.Now())
	m, err := s2.Recv()
	if err != nil || !m.ReplayComplete || len(m.Revocations) != len(active) || m.Revocations[0].Sequence != 1 {
		t.Fatalf("replay after 2: %v %v", m, err)
	}
	// Scopes expire 630 seconds after revoked_at (ADR-0042); ray
	// revocations stay.
	h.clock.Add(11 * time.Minute)
	s3, _ := c.WatchRevocations(ctx, &edgev1.WatchRevocationsRequest{})
	m, err = s3.Recv()
	if err != nil || len(m.Revocations) != 1 || m.Revocations[0].GetRayId() == "" {
		t.Fatalf("replay after expiry: %v %v", m, err)
	}

	// A session that never asked for a decision holds no grants.
	if err := h.svc.Revoker().RevokeSession(ctx, newAppID(), "logout"); err != nil {
		t.Fatal(err)
	}
}

// TestRevocationFromOtherReplica: a revocation written by another control
// plane replica (same store, different Revocations) reaches the stream by
// polling.
func TestRevocationFromOtherReplica(t *testing.T) {
	h := newHarness(t, nil)
	c := edgev1.NewAccessServiceClient(serve(t, h))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, err := c.WatchRevocations(ctx, &edgev1.WatchRevocationsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	other := NewRevocations(h.store, h.tokens, h.clock.Now, nil)
	start := time.Now()
	if err := other.RevokeUser(ctx, "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a70", "user_changed"); err != nil {
		t.Fatal(err)
	}
	m, err := stream.Recv()
	if err != nil || len(m.Revocations) != 1 {
		t.Fatalf("%v %v", m, err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v (FR-POL-07)", d)
	}
}

func TestParseRevocationReason(t *testing.T) {
	for in, want := range map[string]edgev1.RevocationReason{
		"logout": edgev1.RevocationReason_REVOCATION_REASON_LOGOUT, "SESSION_EXPIRED": edgev1.RevocationReason_REVOCATION_REASON_SESSION_EXPIRED,
		"bogus": edgev1.RevocationReason_REVOCATION_REASON_UNSPECIFIED,
	} {
		if got := ParseRevocationReason(in); got != want {
			t.Errorf("%q: %v", in, got)
		}
	}
	if got := scopeRevokedAt(time.Date(2026, 1, 1, 10, 0, 0, 500, time.UTC)); !got.Equal(time.Date(2026, 1, 1, 10, 0, 3, 0, time.UTC)) {
		t.Errorf("rounding: %v", got)
	}
	if got := scopeRevokedAt(time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)); !got.Equal(time.Date(2026, 1, 1, 10, 0, 2, 0, time.UTC)) {
		t.Errorf("whole second: %v", got)
	}
}

var _ contracts.GrantRevoker = (*Revocations)(nil)

// TestLogoutDuringFirstDecision: a logout while a decision is running
// revokes the grant it issues, because the session revocation names the
// token hash WS2 keeps and starts after the grant's iat (FR-IDN-06,
// NFR-SEC-03).
func TestLogoutDuringFirstDecision(t *testing.T) {
	h := newHarness(t, nil)
	sess := exampleSession(t)
	h.sessions.put(exToken, sess)
	pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
	h.apps.put(app(exApp, "crm", pid))
	c := edgev1.NewAccessServiceClient(serve(t, h))
	h.sessions.after = func(call int) {
		if call == 1 {
			h.sessions.remove(exToken)
			if err := h.svc.Revoker().RevokeSession(context.Background(), sess.SessionId, "logout"); err != nil {
				t.Error(err)
			}
		}
	}
	r, err := c.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: exApp, Context: reqCtx()})
	if err != nil {
		t.Fatal(err)
	}
	act, _ := h.store.ActiveRevocations(context.Background(), h.clock.Now())
	sum := sha256.Sum256([]byte(exToken))
	if len(act) != 1 || act[0].Kind != TargetSession || string(act[0].SessionTokenSHA256) != string(sum[:]) {
		t.Fatalf("revocations %+v", act)
	}
	if g := r.Decision.GetGrant(); g != nil && g.IssuedAt.AsTime().After(act[0].RevokedAt) {
		t.Fatalf("grant iat %v after revoked_at %v", g.IssuedAt.AsTime(), act[0].RevokedAt)
	}
}

// TestSessionServiceErrors: only a rejected session is UNAUTHENTICATED; a
// session service that cannot answer is UNAVAILABLE (fail closed, FR-POL-01).
func TestSessionServiceErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want codes.Code
	}{
		{status.Error(codes.Unauthenticated, "x"), codes.Unauthenticated},
		{status.Error(codes.NotFound, "x"), codes.Unauthenticated},
		{status.Error(codes.DeadlineExceeded, "x"), codes.Unavailable},
		{status.Error(codes.Internal, "x"), codes.Unavailable},
		{context.Canceled, codes.Unavailable},
	} {
		h := newHarness(t, nil)
		h.sessions.err = tc.err
		c := edgev1.NewAccessServiceClient(serve(t, h))
		_, err := c.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: exApp, Context: reqCtx()})
		if status.Code(err) != tc.want {
			t.Errorf("%v: got %v, want %v", tc.err, err, tc.want)
		}
	}
}

// TestGrantSignerFailure: a signer that cannot sign makes an audited ERROR
// denial, never a grant (fail closed, NFR-SEC-03, FR-AUD-01).
func TestGrantSignerFailure(t *testing.T) {
	h := newHarness(t, nil)
	h.sessions.put(exToken, exampleSession(t))
	pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
	h.apps.put(app(exApp, "crm", pid))
	h.signer.fail = errors.New("token unavailable")
	c := edgev1.NewAccessServiceClient(serve(t, h))
	r, err := c.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: exApp, Context: reqCtx()})
	if err != nil || r.Decision.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_ERROR {
		t.Fatalf("signer failure: %v %v", r, err)
	}
	if ev := h.audit.all(); len(ev) == 0 {
		t.Fatal("denial not audited")
	}
	h.signer.fail, h.signer.broken = nil, true
	r, err = c.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: exApp, Context: reqCtx()})
	if err != nil || r.Decision.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_ERROR {
		t.Fatalf("malformed signer output: %v %v", r, err)
	}
}

// TestRevokeUnknownSession: a session WS2 does not know holds no grants.
func TestRevokeUnknownSession(t *testing.T) {
	h := newHarness(t, nil)
	if err := h.svc.Revoker().RevokeSession(context.Background(), newAppID(), "logout"); err != nil {
		t.Fatal(err)
	}
	if act, _ := h.store.ActiveRevocations(context.Background(), h.clock.Now()); len(act) != 0 {
		t.Fatalf("revocations %+v", act)
	}
}

// TestDocumentCache: a policy version is parsed once; a new version is
// parsed again (NFR-PERF-03).
func TestDocumentCache(t *testing.T) {
	c := newDocumentCache()
	doc := []byte(`{"schema":"zeroray.policy/v1","root":` + userRule("alice") + `}`)
	rec := PolicyRecord{ID: pA, Version: 1, Document: doc}
	a, err := c.parse(rec)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := c.parse(rec); b != a {
		t.Error("same version parsed twice")
	}
	rec.Version = 2
	if b, _ := c.parse(rec); b == a {
		t.Error("new version served from the cache")
	}
	if _, err := c.parse(PolicyRecord{ID: pB, Version: 1, Document: []byte(`{`)}); err == nil {
		t.Error("broken document parsed")
	}
}
