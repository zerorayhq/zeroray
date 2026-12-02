package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// fakeDataPlane plays the data plane side of IF-2 for continuous
// evaluation (section 7.5): it holds one grant per application of one
// session, follows WatchRevocations and drops the grants a revocation
// covers, and renews grants on request, ending access on a deny.
type fakeDataPlane struct {
	t     *testing.T
	c     edgev1.AccessServiceClient
	token string

	mu      sync.Mutex
	grants  map[string]*edgev1.AccessGrant // by application ID
	dropped chan string                    // application IDs, as they are dropped
}

func newFakeDataPlane(t *testing.T, c edgev1.AccessServiceClient, token string) *fakeDataPlane {
	return &fakeDataPlane{t: t, c: c, token: token, grants: map[string]*edgev1.AccessGrant{}, dropped: make(chan string, 16)}
}

// open authorizes the application and keeps the grant.
func (d *fakeDataPlane) open(appID string) {
	d.t.Helper()
	g := authorize(d.t, d.c, d.token, appID).GetGrant()
	if g == nil {
		d.t.Fatalf("open %s: denied", appID)
	}
	d.mu.Lock()
	d.grants[appID] = g
	d.mu.Unlock()
}

func (d *fakeDataPlane) holds(appID string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.grants[appID] != nil
}

func (d *fakeDataPlane) drop(appID string) {
	d.mu.Lock()
	_, ok := d.grants[appID]
	delete(d.grants, appID)
	d.mu.Unlock()
	if ok {
		d.dropped <- appID
	}
}

// watch follows the revocation stream until ctx ends; it returns once the
// replay is complete.
func (d *fakeDataPlane) watch(ctx context.Context) {
	d.t.Helper()
	stream, err := d.c.WatchRevocations(ctx, &edgev1.WatchRevocationsRequest{})
	if err != nil {
		d.t.Fatal(err)
	}
	if m, err := stream.Recv(); err != nil || !m.ReplayComplete {
		d.t.Fatalf("replay: %v %v", m, err)
	}
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				return
			}
			for _, r := range m.Revocations {
				if app := r.GetApplicationId(); app != "" {
					d.drop(app)
				}
				if jti := r.GetGrantJti(); jti != "" {
					d.mu.Lock()
					var hit string
					for app, g := range d.grants {
						if g.Jti == jti {
							hit = app
						}
					}
					d.mu.Unlock()
					if hit != "" {
						d.drop(hit)
					}
				}
			}
		}
	}()
}

// renew renews the grant of the application and reports whether access
// continues; a deny ends it (FR-POL-04).
func (d *fakeDataPlane) renew(appID string) bool {
	d.t.Helper()
	d.mu.Lock()
	g := d.grants[appID]
	d.mu.Unlock()
	if g == nil {
		return false
	}
	r, err := d.c.RenewGrant(context.Background(), &edgev1.RenewGrantRequest{SessionToken: d.token, ApplicationId: appID, PreviousJti: g.Jti, Context: reqCtx()})
	if err != nil {
		d.t.Fatal(err)
	}
	if ng := r.Decision.GetGrant(); ng != nil {
		d.mu.Lock()
		d.grants[appID] = ng
		d.mu.Unlock()
		return true
	}
	d.drop(appID)
	return false
}

// waitDropped waits until the application's grant is dropped, at most
// limit after start, and returns the time since start.
func (d *fakeDataPlane) waitDropped(appID string, start time.Time, limit time.Duration) time.Duration {
	d.t.Helper()
	deadline := time.After(limit - time.Since(start))
	for {
		select {
		case got := <-d.dropped:
			if got == appID {
				return time.Since(start)
			}
		case <-deadline:
			d.t.Fatalf("grant of %s still held after %v", appID, limit)
			return 0
		}
	}
}

// updateDocument replaces a policy document through the Admin API.
func (h *harness) updateDocument(t *testing.T, id, root string) {
	t.Helper()
	ctx := context.Background()
	g, err := h.svc.AdminHandlers().GetPolicy(ctx, adminapi.GetPolicyRequestObject{Id: uuid.MustParse(id)})
	if err != nil {
		t.Fatal(err)
	}
	var doc adminapi.PolicyDocument
	if err := json.Unmarshal([]byte(`{"schema":"zeroray.policy/v1","root":`+root+`}`), &doc); err != nil {
		t.Fatal(err)
	}
	r, err := h.svc.AdminHandlers().UpdatePolicy(adminCtx, adminapi.UpdatePolicyRequestObject{
		Id: uuid.MustParse(id), Params: adminapi.UpdatePolicyParams{IfMatch: *g.(adminapi.GetPolicy200JSONResponse).Body.Etag},
		Body: &adminapi.PolicyUpdate{Document: &doc},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.(adminapi.UpdatePolicy200JSONResponse); !ok {
		t.Fatalf("update %s: %+v", id, r)
	}
}

// TestPolicyChangeOnFakeDataPlane: a change to a sub-policy revokes the
// grants of every application whose policy references it, and a data plane
// following WatchRevocations drops them within 10 seconds; grants of
// applications whose policies are unaffected stay (FR-POL-07, section 7.5).
// The next decision applies the new policy. Runs on both stores.
func TestPolicyChangeOnFakeDataPlane(t *testing.T) {
	forEachStore(t, func(t *testing.T, s Store) { policyChangeOnFakeDataPlane(t, newHarness(t, s)) })
}

func policyChangeOnFakeDataPlane(t *testing.T, h *harness) {
	h.sessions.put(exToken, exampleSession(t))
	sub := h.createPolicy(t, "Operators", KindSubPolicy, groupRule("grp-ops"))
	crm := h.createPolicy(t, "CRM", KindPolicy, `{"all":[{"ref":"`+sub+`"},{"rule":"mfa","methods":["otp"]}]}`)
	other := h.createPolicy(t, "Wiki", KindPolicy, groupRule("grp-ops"))
	unrelated := h.createPolicy(t, "Billing", KindPolicy, groupRule("grp-ops"))
	appWiki, appBilling := newAppID(), newAppID()
	h.apps.put(app(exApp, "crm", crm))
	h.apps.put(app(appWiki, "wiki", other))
	h.apps.put(app(appBilling, "billing", unrelated))
	c := edgev1.NewAccessServiceClient(serve(t, h))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dp := newFakeDataPlane(t, c, exToken)
	for _, a := range []string{exApp, appWiki, appBilling} {
		dp.open(a)
	}
	dp.watch(ctx)

	// A change to a policy of another application revokes only that one.
	h.updateDocument(t, unrelated, groupRule("grp-finance"))
	dp.waitDropped(appBilling, time.Now(), 10*time.Second)
	if !dp.holds(exApp) || !dp.holds(appWiki) {
		t.Fatal("unaffected grants dropped")
	}
	// Nothing else may be pending: a stray drop of the CRM grant here would
	// let the wait below pass without the sub-policy change.
	select {
	case app := <-dp.dropped:
		t.Fatalf("unexpected drop of %s after the unrelated change", app)
	case <-time.After(200 * time.Millisecond):
	}

	// A change to the sub-policy reaches the application through its ref.
	start := time.Now()
	h.updateDocument(t, sub, groupRule("grp-admins"))
	took := dp.waitDropped(exApp, start, 10*time.Second)
	t.Logf("from the admin change to the grant dropped on the data plane: %v (limit 10 s, FR-POL-07)", took)
	if !dp.holds(appWiki) {
		t.Fatal("wiki grant dropped by an unrelated sub-policy change")
	}
	if d := authorize(t, c, exToken, exApp); d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
		t.Fatalf("decision after the change: %v", d)
	}
}

// TestPeriodicReevaluation: grants last five minutes and the data plane
// renews them; every renewal evaluates the full policy with the current
// time, so a session inside a time window loses access at the first
// renewal after the window closes, without any event (FR-POL-04, section
// 7.5).
func TestPeriodicReevaluation(t *testing.T) {
	h := newHarness(t, nil)
	h.sessions.put(exToken, exampleSession(t))
	// A fixed start, Monday 10:17 UTC, inside a window from 10:00 to 11:00,
	// so the run does not depend on the time of day (no midnight wrap).
	h.clock.mu.Lock()
	h.clock.t = time.Date(2026, 11, 23, 10, 17, 0, 0, time.UTC)
	h.clock.mu.Unlock()
	h.signer.from = h.clock.Now().Add(-time.Hour)
	from := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	days := `["mon","tue","wed","thu","fri","sat","sun"]`
	window := fmt.Sprintf(`{"rule":"time_period","days":%s,"from":"%s","to":"%s"}`, days, from.Format("15:04"), to.Format("15:04"))
	pid := h.createPolicy(t, "Office hours", KindPolicy, `{"all":[`+groupRule("grp-ops")+`,`+window+`]}`)
	h.apps.put(app(exApp, "crm", pid))
	c := edgev1.NewAccessServiceClient(serve(t, h))

	dp := newFakeDataPlane(t, c, exToken)
	dp.open(exApp)
	g := dp.grants[exApp]
	if life := g.ExpiresAt.AsTime().Sub(g.IssuedAt.AsTime()); life != 5*time.Minute {
		t.Fatalf("grant lifetime %v, want 5 minutes (section 7.5)", life)
	}

	// The data plane renews every four minutes, inside the grant lifetime.
	const interval = 4 * time.Minute
	for {
		h.clock.Add(interval)
		at := h.clock.Now()
		ok := dp.renew(exApp)
		if !at.Before(to) {
			if ok {
				t.Fatalf("renewal at %s after the window closed at %s still allowed", at.Format(time.TimeOnly), to.Format(time.TimeOnly))
			}
			if late := at.Sub(to); late >= 5*time.Minute {
				t.Fatalf("access ended %v after the window closed, want under the grant lifetime", late)
			}
			break
		}
		if !ok {
			t.Fatalf("renewal at %s inside the window denied", at.Format(time.TimeOnly))
		}
	}
	if dp.holds(exApp) {
		t.Fatal("grant kept after a denied renewal")
	}
	if d := authorize(t, c, exToken, exApp); d.GetGrant() != nil {
		t.Fatalf("new connection after the window: %v", d)
	}
}
