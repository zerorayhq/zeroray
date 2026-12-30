package store_test

import (
	"context"
	"strconv"
	"sync"
	"testing"

	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// TestTunnelMapGenerationAfterCommit_FR_CON_03 proves that a tunnel map
// generation becomes visible only once the report it stands for is
// committed (ADR-0017 decision 2, IF-4 TunnelMap.generation, ADR-0091).
// nextval is not transactional, so drawing it in the transaction of the
// upsert let other replicas read the new generation with the old report and
// build two maps under one generation. A reader that sees generation
// base+i must therefore also see report i or a later one.
func TestTunnelMapGenerationAfterCommit_FR_CON_03(t *testing.T) {
	pool := coretest.StartDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, base, err := store.TunnelReports(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	const writes = 300
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				reports, gen, err := store.TunnelReports(ctx, pool)
				if err != nil {
					return
				}
				if gen == base {
					continue
				}
				var seen uint64
				for _, r := range reports {
					if r.ReplicaID == "dp-1" {
						seen, _ = strconv.ParseUint(string(r.Report), 10, 64)
					}
				}
				if seen < gen-base {
					select {
					case errs <- "generation " + strconv.FormatUint(gen-base, 10) + " visible with report " + strconv.FormatUint(seen, 10):
					default:
					}
					return
				}
			}
		}()
	}
	for i := uint64(1); i <= writes; i++ {
		if err := store.PutTunnelReport(ctx, pool, store.TunnelReport{ReplicaID: "dp-1", PeerAddress: "10.0.0.1:8444",
			Report: []byte(strconv.FormatUint(i, 10)), ControlPlaneReplica: "cp-a"}); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	_, gen, err := store.TunnelReports(context.Background(), pool)
	if err != nil {
		t.Fatal(err)
	}
	if gen-base != writes {
		t.Errorf("generation advanced by %d for %d reports, want one per report", gen-base, writes)
	}
}
