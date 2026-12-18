package policy

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// pgStore returns a PGStore on a fresh, migrated database: the one named by
// ZERORAY_TEST_PG_DSN (dropped and recreated schema), or a Testcontainers
// PostgreSQL 16. As in deployment (ADR-0006), the runtime role
// zeroray_app exists before the migrations run, and the store connects as
// that role, so every store query runs with only the privileges the
// migrations grant (issue #87).
func pgStore(t *testing.T) *PGStore {
	t.Helper()
	s, _ := pgStoreWithOwner(t)
	return s
}

// pgStoreWithOwner is pgStore that also returns a pool of the migration
// owner, for test setup the runtime role may not do (for example moving a
// temporary grant's end).
func pgStoreWithOwner(t *testing.T) (*PGStore, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("ZERORAY_TEST_PG_DSN")
	if dsn == "" {
		dsn = pgtest.Start(t)
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if os.Getenv("ZERORAY_TEST_PG_DSN") != "" {
		if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        CREATE ROLE zeroray_app LOGIN PASSWORD '`+appRolePassword+`' NOSUPERUSER NOCREATEDB NOCREATEROLE;
    ELSE
        -- DSN mode: a role left by another run gets the test password.
        ALTER ROLE zeroray_app LOGIN PASSWORD '`+appRolePassword+`';
    END IF;
END
$$`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `GRANT USAGE ON SCHEMA public TO zeroray_app`); err != nil {
		t.Fatal(err)
	}
	migs, err := migrate.Load(os.DirFS("../../../db/migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&migrate.Runner{Pool: pool}).Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User, cfg.ConnConfig.Password = "zeroray_app", appRolePassword
	app, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	var user string
	if err := app.QueryRow(ctx, `SELECT current_user`).Scan(&user); err != nil || user != "zeroray_app" {
		t.Fatalf("runtime role connection: %q %v", user, err)
	}
	return &PGStore{Pool: app}, pool
}

// appRolePassword is the test-only password of the runtime role in the
// throwaway test database.
const appRolePassword = "zeroray-app-test"

var pgMu sync.Mutex // ZERORAY_TEST_PG_DSN tests share one database

func forEachStore(t *testing.T, fn func(t *testing.T, s Store)) {
	t.Run("memory", func(t *testing.T) { fn(t, NewMemoryStore()) })
	t.Run("postgres", func(t *testing.T) {
		pgMu.Lock()
		defer pgMu.Unlock()
		fn(t, pgStore(t))
	})
}

const (
	pA = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e1a01"
	pB = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e1a02"
)

// TestStore is the conformance test both stores pass (section 7.1 tables
// of WS3; FR-POL-03 versions, FR-POL-07 revocations, NFR-SEC-03 keys).
func TestStore(t *testing.T) {
	forEachStore(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Millisecond)
		doc := []byte(`{"schema":"zeroray.policy/v1","root":{"rule":"user","idp":"` + exIDP + `","in":["a"]}}`)
		a := PolicyRecord{ID: pA, Name: "Alpha", Kind: KindSubPolicy, Enabled: true, Version: 1, Revision: 1, Document: doc, CreatedAt: now, UpdatedAt: now, UpdatedBy: "x"}
		if err := s.CreatePolicy(ctx, a); err != nil {
			t.Fatal(err)
		}
		dup := a
		dup.ID = pB
		dup.Name = "ALPHA"
		if err := s.CreatePolicy(ctx, dup); !errors.Is(err, ErrNameTaken) {
			t.Fatalf("duplicate name: %v", err)
		}
		bdoc := []byte(`{"schema":"zeroray.policy/v1","root":{"ref":"` + pA + `"}}`)
		b := PolicyRecord{ID: pB, Name: "Beta", Kind: KindPolicy, Enabled: true, Version: 1, Revision: 1, Document: bdoc, CreatedAt: now, UpdatedAt: now}
		if err := s.CreatePolicy(ctx, b); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetPolicy(ctx, pA)
		if err != nil || got.Name != "Alpha" || !jsonEqual(got.Document, doc) || !got.CreatedAt.Equal(now) {
			t.Fatalf("get: %+v %v", got, err)
		}
		if _, err := s.GetPolicy(ctx, "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e1aff"); !errors.Is(err, contracts.ErrNotFound) {
			t.Fatalf("missing: %v", err)
		}
		list, _ := s.ListPolicies(ctx, PolicyFilter{}, "", 10)
		if len(list) != 2 || list[0].ID != pA {
			t.Fatalf("list %v", list)
		}
		list, _ = s.ListPolicies(ctx, PolicyFilter{Kind: KindPolicy}, "", 10)
		if len(list) != 1 || list[0].ID != pB {
			t.Fatalf("kind filter %v", list)
		}
		list, _ = s.ListPolicies(ctx, PolicyFilter{Query: "et"}, "", 10)
		if len(list) != 1 || list[0].ID != pB {
			t.Fatalf("query filter %v", list)
		}
		list, _ = s.ListPolicies(ctx, PolicyFilter{}, pA, 10)
		if len(list) != 1 || list[0].ID != pB {
			t.Fatalf("cursor %v", list)
		}
		refs, _ := s.PoliciesReferencing(ctx, pA)
		if len(refs) != 1 || refs[0] != pB {
			t.Fatalf("refs %v", refs)
		}

		// Versions and optimistic concurrency.
		a2 := got
		a2.Revision, a2.Version = 2, 2
		a2.Document = []byte(`{"schema":"zeroray.policy/v1","root":{"rule":"user","idp":"` + exIDP + `","in":["b"]}}`)
		keepA := now
		polRev := RevocationRecord{Kind: TargetApplication, Target: exApp, RevokedAt: now, KeepUntil: &keepA}
		if err := s.UpdatePolicy(ctx, a2, true, []RevocationRecord{polRev}); err != nil {
			t.Fatal(err)
		}
		if act, _ := s.ActiveRevocations(ctx, now.Add(-time.Second)); len(act) != 1 || act[0].Target != exApp || act[0].RevokedAt.Before(now) {
			t.Fatalf("revocation with update %+v", act)
		}
		stale := a2
		stale.Revision = 2
		if err := s.UpdatePolicy(ctx, stale, false, []RevocationRecord{polRev}); !errors.Is(err, ErrRevisionMismatch) {
			t.Fatalf("stale update %v", err)
		}
		if act, _ := s.ActiveRevocations(ctx, now.Add(-time.Second)); len(act) != 1 {
			t.Fatalf("failed update wrote a revocation %+v", act)
		}
		if err := s.UpdatePolicy(ctx, a2, false, nil); !errors.Is(err, ErrRevisionMismatch) {
			t.Fatalf("stale revision: %v", err)
		}
		vs, _ := s.ListPolicyVersions(ctx, pA, 0, 10)
		if len(vs) != 2 || vs[0].Version != 2 || !jsonEqual(vs[1].Document, doc) {
			t.Fatalf("versions %v", vs)
		}
		vs, _ = s.ListPolicyVersions(ctx, pA, 2, 10)
		if len(vs) != 1 || vs[0].Version != 1 {
			t.Fatalf("versions before 2 %v", vs)
		}
		if v, err := s.GetPolicyVersion(ctx, pA, 1); err != nil || !jsonEqual(v.Document, doc) {
			t.Fatalf("version 1: %v", err)
		}
		if _, err := s.GetPolicyVersion(ctx, pA, 9); !errors.Is(err, contracts.ErrNotFound) {
			t.Fatalf("version 9: %v", err)
		}
		if err := s.DeletePolicy(ctx, pB, 7); !errors.Is(err, ErrRevisionMismatch) {
			t.Fatalf("delete stale: %v", err)
		}
		if err := s.DeletePolicy(ctx, pB, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ListPolicyVersions(ctx, pB, 0, 10); !errors.Is(err, contracts.ErrNotFound) {
			t.Fatalf("versions of deleted: %v", err)
		}

		// Grants and session token hashes.
		g := GrantRecord{JTI: exPrevJTI, SessionID: pA, UserID: pB, ApplicationID: exApp, RayGroupID: exGroup,
			Ctx: "ctx", IssuedAt: now.Truncate(time.Second), ExpiresAt: now.Truncate(time.Second).Add(5 * time.Minute)}
		if err := s.InsertGrant(ctx, g); err != nil {
			t.Fatal(err)
		}
		if gg, err := s.GetGrant(ctx, exPrevJTI); err != nil || gg.SessionID != pA || !gg.ExpiresAt.Equal(g.ExpiresAt) {
			t.Fatalf("grant %+v %v", gg, err)
		}
		h := sha256.Sum256([]byte("token"))

		// Revocations.
		keep := now.Add(time.Minute)
		s1, err := s.InsertRevocation(ctx, RevocationRecord{Kind: TargetSession, Target: pA, SessionTokenSHA256: h[:],
			Reason: int32(edgev1.RevocationReason_REVOCATION_REASON_LOGOUT), RevokedAt: now, KeepUntil: &keep})
		if err != nil {
			t.Fatal(err)
		}
		s2, _ := s.InsertRevocation(ctx, RevocationRecord{Kind: TargetRay, Target: pB, RevokedAt: now})
		if s2 <= s1 {
			t.Fatalf("sequence %d after %d", s2, s1)
		}
		act := withoutApplications(s.ActiveRevocations(ctx, now))
		if len(act) != 2 || act[0].Sequence != s1 || string(act[0].SessionTokenSHA256) != string(h[:]) || act[1].KeepUntil != nil {
			t.Fatalf("active %+v", act)
		}
		act = withoutApplications(s.ActiveRevocations(ctx, now.Add(2*time.Minute)))
		if len(act) != 1 || act[0].Kind != TargetRay {
			t.Fatalf("active later %+v", act)
		}

		// Pruning.
		if err := s.Prune(ctx, now.Add(72*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetGrant(ctx, exPrevJTI); !errors.Is(err, contracts.ErrNotFound) {
			t.Fatalf("grant after prune %v", err)
		}
		act = withoutApplications(s.ActiveRevocations(ctx, now))
		if len(act) != 1 {
			t.Fatalf("after prune revocations %v", act)
		}
	})
}

// TestPDPOnPostgres runs the decision path on the PostgreSQL store
// (FR-POL-01, FR-ACC-04, FR-AUD-01).
func TestPDPOnPostgres(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	h := newHarness(t, pgStore(t))
	h.seedExamples(t)
	c := edgev1.NewAccessServiceClient(serve(t, h))
	if d := authorize(t, c, exToken, exApp); d.GetGrant() == nil {
		t.Fatalf("denied: %v", d)
	}
	r, err := c.RenewGrant(context.Background(), &edgev1.RenewGrantRequest{SessionToken: exToken, ApplicationId: exApp, PreviousJti: exPrevJTI, Context: reqCtx()})
	if err != nil || r.Decision.GetGrant() == nil {
		t.Fatalf("renew: %v %v", r, err)
	}
	if err := h.svc.Revoker().RevokeSession(context.Background(), exampleSession(t).SessionId, "logout"); err != nil {
		t.Fatal(err)
	}
	act, _ := h.store.ActiveRevocations(context.Background(), time.Now())
	if len(act) != 1 || act[0].Kind != TargetSession {
		t.Fatalf("revocations %v", act)
	}
}

// withoutApplications drops the application revocation written with a
// policy update, whose times the PostgreSQL store takes from its clock.
func withoutApplications(rs []RevocationRecord, err error) []RevocationRecord {
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(rs, func(r RevocationRecord) bool { return r.Kind == TargetApplication })
}

// TestRuntimeRolePrivileges: zeroray_app holds only the privileges
// PGStore needs (ADR-0006, issue #87): versions are append-only, and the
// runtime role can neither rewrite revocations nor change the schema. Each
// rejected statement must fail with insufficient_privilege, not some other
// error (issue #89).
func TestRuntimeRolePrivileges(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	s := pgStore(t)
	ctx := context.Background()
	for _, q := range []string{
		`UPDATE policy_versions SET created_by = 'x'`,
		`DELETE FROM policy_versions`,
		`UPDATE revocations SET reason = 0`,
		`UPDATE access_grants SET ctx = 'x'`,
		`TRUNCATE access_grants`,
		`TRUNCATE revocations`,
		`TRUNCATE policy_versions`,
		`SELECT setval('revocations_sequence_seq', 1)`,
		`UPDATE webhook_decisions SET subject = 'x'`,
		`UPDATE webhook_deliveries SET received_at = now()`,
		// Time-limited access (ADR-0069): never deleted, uses never
		// updated, and only decision and end columns updated.
		`DELETE FROM access_requests`,
		`DELETE FROM temporary_grants`,
		`DELETE FROM temporary_grant_uses`,
		`UPDATE temporary_grant_uses SET used_at = now()`,
		`UPDATE access_requests SET justification = 'x'`,
		`UPDATE access_requests SET requested_duration_s = 900`,
		`UPDATE temporary_grants SET not_after = now()`,
		`UPDATE temporary_grants SET user_id = gen_random_uuid()`,
		`TRUNCATE access_requests`,
		`TRUNCATE temporary_grants`,
		`TRUNCATE temporary_grant_uses`,
		`DROP TABLE revocations`,
		`CREATE TABLE intruder (id int)`,
	} {
		_, err := s.Pool.Exec(ctx, q)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Errorf("%s: want insufficient_privilege (42501), got %v", q, err)
		}
	}
}

// TestGrantIssuedAtDatabaseClock: PostgreSQL records a grant's issued_at
// from the database clock of the inserting transaction, not the replica's
// clock, so it compares with other database-stamped times such as an SSH
// host key pin reset (ADR-0050 decision 5, FR-ACC-06).
func TestGrantIssuedAtDatabaseClock(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	s := pgStore(t)
	ctx := context.Background()
	id := "0193a6f0-0000-7000-8000-00000000f001"
	skewed := time.Now().Add(-3 * time.Hour).UTC().Truncate(time.Second)
	var before time.Time
	if err := s.Pool.QueryRow(ctx, `SELECT now()`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertGrant(ctx, GrantRecord{JTI: id, SessionID: id, UserID: id, ApplicationID: id, RayGroupID: id,
		Ctx: "ctx", IssuedAt: skewed, ExpiresAt: skewed.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	var after time.Time
	if err := s.Pool.QueryRow(ctx, `SELECT now()`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	g, err := s.GetGrant(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if g.IssuedAt.Before(before) || g.IssuedAt.After(after) {
		t.Fatalf("issued_at %v, want the database clock between %v and %v (not the replica's %v)", g.IssuedAt, before, after, skewed)
	}
	if !g.ExpiresAt.Equal(skewed.Add(time.Hour)) {
		t.Fatalf("expires_at %v changed", g.ExpiresAt)
	}
}
