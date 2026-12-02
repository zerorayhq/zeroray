package adminapi

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// CredentialsRewrapper re-wraps the sealed target credentials of
// applications under a new master key during master key rotation
// (FR-CRT-04, NFR-SEC-04, #131, ADR-0046). It implements
// contracts.SealedRewrapper for WS11's re-wrap job: rows are walked by
// application ID, each value is resealed with its own associated data,
// a row changes only if it still holds the value that was read, and the
// row version and ETag stay as they are because the plaintext does not
// change.
type CredentialsRewrapper struct {
	Store    *store.Store
	Envelope *envelope.Envelope
}

var _ contracts.SealedRewrapper = CredentialsRewrapper{}

// Name implements contracts.SealedRewrapper.
func (CredentialsRewrapper) Name() string { return "ws1/applications" }

// RowKeys of this rewrapper are "applications/<id>/credentials"; they are
// both the cursor (RewrapRequest.After, RewrapResult.Next) and the entries
// of Failed, and hold no secret.
const (
	rowKeyPrefix = "applications/"
	rowKeySuffix = "/credentials"
)

func credentialsRowKey(applicationID string) string {
	return rowKeyPrefix + applicationID + rowKeySuffix
}

// applicationIDFromRowKey parses a cursor; "" starts a pass.
func applicationIDFromRowKey(key string) (string, error) {
	if key == "" {
		return "", nil
	}
	id, ok := strings.CutPrefix(key, rowKeyPrefix)
	if ok {
		id, ok = strings.CutSuffix(id, rowKeySuffix)
	}
	if !ok || !store.ValidID(id) {
		return "", fmt.Errorf("ws1/applications: cursor %q is not a RowKey of this rewrapper", key)
	}
	return id, nil
}

// rowFailure reports whether a Reseal error concerns only this value: it
// cannot be opened (envelope.ErrDecrypt, which also covers a malformed
// value) or it is wrapped under a master key the provider does not have.
// Any other error, for example an unreachable token, fails the whole call.
// The envelope has no sentinel for an unknown key yet, so the messages of
// the software and PKCS#11 providers are matched.
func rowFailure(err error) bool {
	if errors.Is(err, envelope.ErrDecrypt) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "envelope: unknown master key") ||
		(strings.Contains(msg, "envelope: found 0 AES keys labeled"))
}

// RewrapSealed implements contracts.SealedRewrapper.
func (r CredentialsRewrapper) RewrapSealed(ctx context.Context, req contracts.RewrapRequest) (contracts.RewrapResult, error) {
	if r.Store == nil || r.Envelope == nil {
		return contracts.RewrapResult{}, errors.New("ws1/applications: rewrapper without store or envelope")
	}
	if req.Batch <= 0 || req.Target == "" {
		return contracts.RewrapResult{}, fmt.Errorf("ws1/applications: invalid rewrap request (batch %d)", req.Batch)
	}
	after, err := applicationIDFromRowKey(req.After)
	if err != nil {
		return contracts.RewrapResult{}, err
	}
	rows, err := store.ListSealedCredentials(ctx, r.Store.Pool, after, req.Batch)
	if err != nil {
		return contracts.RewrapResult{}, fmt.Errorf("ws1/applications: %w", err)
	}
	var res contracts.RewrapResult
	for _, row := range rows {
		out, changed, err := r.Envelope.Reseal(ctx, row.Sealed, credentialsAAD(row.ApplicationID), req.Target)
		switch {
		case ctx.Err() != nil:
			return contracts.RewrapResult{}, fmt.Errorf("ws1/applications: %w", ctx.Err())
		case err != nil && !errors.Is(err, envelope.ErrNotTargetKey) && rowFailure(err):
			res.Failed = append(res.Failed, credentialsRowKey(row.ApplicationID))
			continue
		case err != nil:
			// Whole-call conditions (ErrNotTargetKey, an unreachable token):
			// the job retries the same request.
			return contracts.RewrapResult{}, fmt.Errorf("ws1/applications: %w", err)
		case !changed:
			continue
		}
		ok, err := store.ReplaceSealedCredentials(ctx, r.Store.Pool, row.ApplicationID, row.Sealed, out)
		if err != nil {
			return contracts.RewrapResult{}, fmt.Errorf("ws1/applications: %w", err)
		}
		if ok {
			res.Rewrapped++
		}
	}
	if len(rows) == req.Batch {
		res.Next = credentialsRowKey(rows[len(rows)-1].ApplicationID)
	}
	if res.Remaining, err = store.CountCredentialsNotUnder(ctx, r.Store.Pool, req.Target); err != nil {
		return contracts.RewrapResult{}, fmt.Errorf("ws1/applications: %w", err)
	}
	return res, nil
}
