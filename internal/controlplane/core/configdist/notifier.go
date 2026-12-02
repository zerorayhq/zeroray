package configdist

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// Notifier implements contracts.RevisionNotifier: other workstreams call
// it after a committed change that affects distributed configuration
// (policies, identity providers, certificates, grant keys). It bumps the
// revision, which every replica picks up through NOTIFY.
type Notifier struct {
	Store *store.Store
}

var _ contracts.RevisionNotifier = Notifier{}

// ConfigChanged bumps the configuration revision.
func (n Notifier) ConfigChanged(ctx context.Context, reason string) error {
	return n.Store.Tx(ctx, func(tx pgx.Tx) error {
		_, err := store.BumpRevision(ctx, tx, reason)
		return err
	})
}
