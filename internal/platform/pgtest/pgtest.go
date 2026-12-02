// Package pgtest starts a throwaway PostgreSQL 16 for tests with
// Testcontainers (specification section 9). Tests skip when no container
// runtime is reachable, except in CI (CI set), where Docker is required.
package pgtest

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

// Image is the PostgreSQL image used by tests: the oldest supported major
// version (section 9: PostgreSQL 16 or higher).
const Image = "postgres:16-alpine"

// Start starts PostgreSQL and returns a DSN; the container is removed when
// the test ends. It skips in -short mode and when Docker is unavailable
// outside CI.
func Start(t testing.TB) string {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping PostgreSQL test in -short mode")
	}
	if !DockerAvailable() {
		if os.Getenv("CI") != "" {
			t.Fatal("Docker is required in CI for PostgreSQL tests")
		}
		t.Skip("Docker is not available; skipping PostgreSQL test")
	}
	ctx := context.Background()
	c, err := postgres.Run(ctx, Image,
		postgres.WithDatabase("zeroray"),
		postgres.WithUsername("zeroray"),
		postgres.WithPassword("test-only"),
		postgres.BasicWaitStrategies(),
	)
	if err != nil {
		t.Fatalf("start PostgreSQL: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(c) })
	dsn, err := c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	return dsn
}

// DockerAvailable reports whether a container runtime answers within 5s.
func DockerAvailable() (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	p, err := testcontainers.NewDockerProvider()
	if err != nil {
		return false
	}
	defer func() { _ = p.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return p.Health(ctx) == nil
}
