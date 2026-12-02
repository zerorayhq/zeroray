package policy

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

// clockedApps records the store clock each time the decision reads the
// application, as WS1's pin reset is stamped by the same database clock.
type clockedApps struct {
	*fakeApps
	store  Store
	readAt []time.Time
}

func (c *clockedApps) GetApplication(ctx context.Context, id string) (adminapi.Application, error) {
	t, err := c.store.Clock(ctx)
	if err != nil {
		return adminapi.Application{}, err
	}
	c.readAt = append(c.readAt, t)
	return c.fakeApps.GetApplication(ctx, id)
}

// TestLookupGrant_ADR0050 checks WS3's contracts.GrantLookup provider: the
// SSH host key check of FR-ACC-06 finds an issued grant by jti, and its
// IssuedAt is the database clock read before the decision read the
// application, not the control plane replica's clock (ADR-0050 decision 5),
// so a grant decided on an application read from before a pin reset is
// never newer than that reset. Unknown and malformed jti values return
// contracts.ErrGrantNotFound.
func TestLookupGrant_ADR0050(t *testing.T) {
	forEachStore(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		apps := &clockedApps{fakeApps: &fakeApps{}, store: s}
		h := newHarnessWith(t, s, func(c *Config) { c.Applications = apps })
		h.apps = apps.fakeApps
		// The replica clock runs three hours behind the database.
		h.clock.Add(-3 * time.Hour)
		h.sessions.put(exToken, exampleSession(t))
		pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
		a := app(exApp, "jump", pid)
		a.Protocol = adminapi.ApplicationProtocolSsh
		h.apps.put(a)
		c := edgev1.NewAccessServiceClient(serve(t, h))

		before, err := s.Clock(ctx)
		if err != nil {
			t.Fatal(err)
		}
		apps.readAt = nil
		g := authorize(t, c, exToken, exApp).GetGrant()
		if g == nil {
			t.Fatal("denied")
		}
		if len(apps.readAt) != 1 {
			t.Fatalf("application read %d times", len(apps.readAt))
		}

		got, err := h.svc.LookupGrant(ctx, g.Jti)
		if err != nil {
			t.Fatalf("lookup: %v", err)
		}
		if got.JTI != g.Jti || got.ApplicationID != exApp || got.RayGroupID != g.RayGroupId ||
			!got.ExpiresAt.Equal(g.ExpiresAt.AsTime()) {
			t.Fatalf("lookup %+v, grant %v", got, g)
		}
		if got.IssuedAt.Before(before) || got.IssuedAt.After(apps.readAt[0]) {
			t.Fatalf("issued_at %v, want the database clock between %v and the application read %v (replica iat %v)",
				got.IssuedAt, before, apps.readAt[0], g.IssuedAt.AsTime())
		}
		if got.IssuedAt.Location() != time.UTC || got.ExpiresAt.Location() != time.UTC {
			t.Fatalf("times not in UTC: %+v", got)
		}

		for _, jti := range []string{"0193a6f0-0000-7000-8000-00000000dead", "not-a-uuid", ""} {
			if _, err := h.svc.LookupGrant(ctx, jti); !errors.Is(err, contracts.ErrGrantNotFound) {
				t.Errorf("lookup %q: %v, want ErrGrantNotFound", jti, err)
			}
		}
	})
}

// TestLookupGrantStoreFailure checks that a failing store is reported as
// an error other than ErrGrantNotFound, so WS1 refuses the host key report
// instead of treating the grant as unknown (FR-ACC-06, ADR-0050).
func TestLookupGrantStoreFailure(t *testing.T) {
	s := &failingGrantStore{MemoryStore: NewMemoryStore()}
	h := newHarness(t, s)
	_, err := h.svc.LookupGrant(context.Background(), "0193a6f0-0000-7000-8000-00000000beef")
	if err == nil || errors.Is(err, contracts.ErrGrantNotFound) {
		t.Fatalf("lookup with a failing store: %v", err)
	}
}

// TestAuthorizeClockFailure checks that the decision fails closed when the
// database clock cannot be read: Unavailable and no grant recorded
// (FR-ACC-06, ADR-0050 decision 5).
func TestAuthorizeClockFailure(t *testing.T) {
	s := &failingGrantStore{MemoryStore: NewMemoryStore(), clockFail: true}
	h := newHarness(t, s)
	h.sessions.put(exToken, exampleSession(t))
	pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
	h.apps.put(app(exApp, "jump", pid))
	c := edgev1.NewAccessServiceClient(serve(t, h))
	_, err := c.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: exApp, Context: reqCtx()})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("authorize without the database clock: %v, want Unavailable", err)
	}
	s.mu.Lock()
	n := len(s.grants)
	s.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d grants recorded", n)
	}
}

type failingGrantStore struct {
	*MemoryStore
	clockFail bool
}

func (f *failingGrantStore) GetGrant(context.Context, string) (GrantRecord, error) {
	return GrantRecord{}, errors.New("store down")
}

func (f *failingGrantStore) Clock(ctx context.Context) (time.Time, error) {
	if f.clockFail {
		return time.Time{}, errors.New("store down")
	}
	return f.MemoryStore.Clock(ctx)
}
