// Package revocation delivers the application grant revocations queued by
// the Admin API to the policy engine (FR-POL-01, ADR-0024).
//
// The Admin API writes a row to application_revocations in the same
// transaction as the change that invalidates an application's grants. The
// singleton job in this package calls GrantRevoker.RevokeApplication for
// every queued application and deletes the rows once the call succeeded,
// so a revocation survives a crash and an unavailable policy engine
// (delivery is at least once; RevokeApplication is idempotent).
package revocation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// Forwarder drains the application_revocations outbox.
type Forwarder struct {
	Store   *store.Store
	Revoker contracts.GrantRevoker
	// Batch is the number of rows read at once; 0 means 100.
	Batch  int
	Logger *slog.Logger
}

type key struct {
	app    string
	reason edgev1.RevocationReason
}

// Forward revokes the grants of every queued application. A failed
// revocation keeps its rows for the next run; the others are deleted, and
// rows behind a failing one are still attempted.
func (f *Forwarder) Forward(ctx context.Context) error {
	batch := f.Batch
	if batch == 0 {
		batch = 100
	}
	var after int64
	var errs []error
	failed := map[key]bool{}
	for {
		pending, err := store.PendingRevocations(ctx, f.Store.Pool, after, batch)
		if err != nil {
			return err
		}
		if len(pending) == 0 {
			break
		}
		after = pending[len(pending)-1].Seq
		// One call per application and reason, however often it was
		// queued; a key that failed in this run is not tried again.
		seqs := map[key][]int64{}
		var order []key
		for _, r := range pending {
			k := key{r.ApplicationID, r.Reason}
			if failed[k] {
				continue
			}
			if _, seen := seqs[k]; !seen {
				order = append(order, k)
			}
			seqs[k] = append(seqs[k], r.Seq)
		}
		var done []int64
		for _, k := range order {
			if err := f.Revoker.RevokeApplication(ctx, k.app, k.reason); err != nil {
				failed[k] = true
				errs = append(errs, fmt.Errorf("revocation: application %s: %w", k.app, err))
				continue
			}
			done = append(done, seqs[k]...)
		}
		if err := store.DeleteRevocations(ctx, f.Store.Pool, done); err != nil {
			return err
		}
		if len(pending) < batch {
			break
		}
	}
	if len(errs) > 0 {
		if f.Logger != nil {
			f.Logger.WarnContext(ctx, "application grant revocations failed; retrying", "failed", len(errs), "error", errs[0])
		}
		return errors.Join(errs...)
	}
	return nil
}
