// Package coretest holds test helpers for the WS1 control plane packages:
// a migrated PostgreSQL database and test principals.
package coretest

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/rbac"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// MigrationsDir returns the repository's db/migrations directory.
func MigrationsDir() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "db", "migrations")
}

// StartDB starts PostgreSQL (skipping without Docker outside CI), applies
// every migration and returns a pool closed at the end of the test.
func StartDB(t testing.TB) *pgxpool.Pool {
	t.Helper()
	dsn := pgtest.Start(t)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	migs, err := migrate.Load(os.DirFS(MigrationsDir()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&migrate.Runner{Pool: pool}).Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	return pool
}

// AppRole is the runtime role of ADR-0006, which owns no tables and holds
// only the migrations' conditional GRANTs.
const AppRole = "zeroray_app"

// StartAppDB is StartDB with the runtime role created before the
// migrations, so their conditional GRANTs apply as in a deployment. It
// returns the owner pool and a pool whose connections act as AppRole.
func StartAppDB(t testing.TB) (owner, app *pgxpool.Pool) {
	t.Helper()
	dsn := pgtest.Start(t)
	ctx := context.Background()
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Exec(ctx, `DO $$ BEGIN
		IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '`+AppRole+`') THEN
			CREATE ROLE `+AppRole+` NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
		END IF; END $$`)
	_ = c.Close(ctx)
	// A concurrent creation by another test package is not an error.
	var pgErr *pgconn.PgError
	raced := errors.As(err, &pgErr) && (pgErr.Code == "42710" || pgErr.Code == "23505")
	if err != nil && !raced {
		t.Fatal(err)
	}
	owner, err = pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	migs, err := migrate.Load(os.DirFS(MigrationsDir()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&migrate.Runner{Pool: owner}).Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	cfg := owner.Config().Copy()
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE "+AppRole)
		return err
	}
	app, err = pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	return owner, app
}

// PrincipalID is the ID of every test principal.
var PrincipalID = uuid.MustParse("0193a6f0-0000-7000-8000-00000000e009")

// Authenticator accepts "Authorization: Bearer test:<role>[,<role>...]"
// where role is sa, pa or au, and rejects everything else.
var Authenticator = rbac.AuthenticatorFunc(func(r *http.Request) (rbac.Principal, error) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer test:")
	if !ok {
		return rbac.Principal{}, rbac.ErrUnauthenticated
	}
	p := rbac.Principal{ID: PrincipalID.String(), Name: "test-token", Type: adminapi.PrincipalTypeApiToken, Roles: []rbac.Role{}}
	for _, short := range strings.Split(tok, ",") {
		switch short {
		case "sa":
			p.Roles = append(p.Roles, rbac.SystemAdministrator)
		case "pa":
			p.Roles = append(p.Roles, rbac.PolicyAdministrator)
		case "au":
			p.Roles = append(p.Roles, rbac.Auditor)
		}
	}
	return p, nil
})

// Token returns the bearer value for roles (sa, pa, au).
func Token(roles ...string) string { return "Bearer test:" + strings.Join(roles, ",") }
