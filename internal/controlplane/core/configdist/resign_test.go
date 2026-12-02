package configdist_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// plainSigner wraps the payload without a signature, so the test can read
// the ray configuration back.
type plainSigner struct{}

func (plainSigner) Sign(_ context.Context, payloadType string, payload []byte) (*commonv1.SignedMessage, error) {
	return &commonv1.SignedMessage{PayloadType: payloadType, Payload: payload}, nil
}

func groupConfig(t *testing.T, g *edgev1.RayGroup) *tunnelv1.RayConfig {
	t.Helper()
	var cfg tunnelv1.RayConfig
	if err := proto.Unmarshal(g.GetRayConfig().GetPayload(), &cfg); err != nil {
		t.Fatal(err)
	}
	return &cfg
}

// TestRayConfigResigned proves that the control plane signs every
// ray group's configuration again, with a new revision and a later
// issued_at but the same content, while nothing changes, so a ray
// behind a healthy control plane stops honoring the degraded grace of
// expired grants (ADR-0042, api/spec/access-grant.md section 2.3,
// NFR-SEC-03, NFR-HA-02).
func TestRayConfigResigned(t *testing.T) {
	// The default interval keeps a ray within the 60 seconds the
	// contract allows, including one poll and a build.
	if limit := 60 * time.Second; configdist.ResignAfter+configdist.PollInterval+5*time.Second > limit {
		t.Fatalf("re-sign interval %v plus poll %v exceeds %v", configdist.ResignAfter, configdist.PollInterval, limit)
	}

	e := setupWith(t, func(d *configdist.Distributor) {
		d.ResignAfter = 2 * time.Second
		d.Builder.Sources.Signer = plainSigner{}
	})
	updates := receive(e.watch(t))
	first := <-updates
	if first.err != nil {
		t.Fatal(first.err)
	}
	groups := first.resp.GetSnapshot().GetRayGroups()
	if len(groups) != 1 || groups[0].GetRayConfig() == nil {
		t.Fatalf("snapshot groups %v", groups)
	}
	prev := groupConfig(t, groups[0])
	rev := first.resp.Revision

	// Two re-signs in a row, so the first one is not just the build of a
	// revision taken before the test started watching.
	for range 2 {
		deadline := time.After(20 * time.Second)
		var next *tunnelv1.RayConfig
		for next == nil {
			select {
			case <-deadline:
				t.Fatalf("ray configuration not re-signed within 20 seconds after revision %d", rev)
			case u := <-updates:
				if u.err != nil {
					t.Fatal(u.err)
				}
				for _, c := range u.resp.GetDelta().GetChanges() {
					if g := c.GetUpsertRayGroup(); g != nil && g.RayGroupId == groupID {
						next = groupConfig(t, g)
					} else {
						t.Fatalf("re-sign changed more than the ray configuration: %v", c)
					}
				}
				if next != nil && u.resp.Revision == rev {
					// A rebuild at the same revision (the notification
					// listener starting) signs again too; not a re-sign.
					prev, next = next, nil
					continue
				}
				if u.resp.Revision < rev {
					t.Fatalf("revision went back from %d to %d", rev, u.resp.Revision)
				}
				rev = u.resp.Revision
			}
		}
		if next.Revision != rev || !next.IssuedAt.AsTime().After(prev.IssuedAt.AsTime()) {
			t.Fatalf("re-signed configuration revision %d issued %v, previous issued %v", next.Revision, next.IssuedAt.AsTime(), prev.IssuedAt.AsTime())
		}
		a, b := proto.Clone(prev).(*tunnelv1.RayConfig), proto.Clone(next).(*tunnelv1.RayConfig)
		a.Revision, a.IssuedAt, b.Revision, b.IssuedAt = 0, nil, 0, nil
		if !proto.Equal(a, b) {
			t.Fatalf("content changed on re-sign:\n%v\n%v", a, b)
		}
		prev = next
	}
}

// TestBumpRevisionIfOlder proves that only a revision older than the
// interval leads to a new one, that concurrent callers take one revision
// between them, and that old re-sign revisions are pruned (ADR-0042).
func TestBumpRevisionIfOlder(t *testing.T) {
	pool := coretest.StartDB(t)
	ctx := context.Background()
	st := store.New(pool)
	// An old re-sign revision, then a change.
	if _, err := pool.Exec(ctx, `INSERT INTO config_revisions (reason, created_at) VALUES ($1, now() - interval '2 days')`, store.ResignReason); err != nil {
		t.Fatal(err)
	}
	var first uint64
	if err := st.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		first, err = store.BumpRevision(ctx, tx, "change")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, bumped, err := store.BumpRevisionIfOlder(ctx, pool, time.Minute, time.Now()); err != nil || bumped {
		t.Fatalf("fresh revision re-signed: %v %v", bumped, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE config_revisions SET created_at = now() - interval '1 day 1 hour'`); err != nil {
		t.Fatal(err)
	}
	results := make(chan bool, 4)
	for range 4 {
		go func() {
			_, bumped, err := store.BumpRevisionIfOlder(ctx, pool, time.Minute, time.Now())
			if err != nil {
				t.Error(err)
			}
			results <- bumped
		}()
	}
	n := 0
	for range 4 {
		if <-results {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d concurrent re-sign revisions, want 1", n)
	}
	var count int
	var last int64
	if err := pool.QueryRow(ctx, `SELECT count(*), max(revision) FROM config_revisions`).Scan(&count, &last); err != nil {
		t.Fatal(err)
	}
	// The change and the new re-sign revision remain; the old re-sign
	// revision is pruned.
	if count != 2 || last != int64(first)+1 {
		t.Fatalf("%d revisions, latest %d (first %d)", count, last, first)
	}
}
