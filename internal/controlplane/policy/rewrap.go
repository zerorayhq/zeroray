package policy

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// Resealer re-seals a sealed value under a target master key with the same
// associated data (envelope.Envelope.Reseal).
type Resealer interface {
	Reseal(ctx context.Context, sealed, associatedData []byte, target string) ([]byte, bool, error)
}

// SecretsRewrapper re-wraps the sealed HMAC secrets of webhook endpoints
// under a new master key during master key rotation (FR-CRT-04,
// NFR-SEC-04, ADR-0046). It implements contracts.SealedRewrapper for
// WS11's re-wrap job: rows are walked by endpoint ID, each secret is
// resealed with its own associated data, a row changes only if it still
// holds the value that was read, and the endpoint revision and ETag stay
// as they are because the plaintext does not change.
type SecretsRewrapper struct {
	store    WebhookStore
	resealer Resealer
}

var _ contracts.SealedRewrapper = SecretsRewrapper{}

// NewSecretsRewrapper returns the rewrapper of the webhook secrets kept in
// store, resealed by resealer (normally the control plane's
// envelope.Envelope). It needs no Service, so a process that only retires
// a master key (the retire-master-key command) can register it (ADR-0046,
// #168). It returns nil when store or resealer is nil, including a typed
// nil such as a nil *envelope.Envelope of a deployment without a key
// provider, so a caller can pass its variables as they are.
func NewSecretsRewrapper(store WebhookStore, resealer Resealer) contracts.SealedRewrapper {
	if isNil(store) || isNil(resealer) {
		return nil
	}
	return SecretsRewrapper{store: store, resealer: resealer}
}

// SecretsRewrapper returns the rewrapper of the webhook secrets, or nil
// when the service has no sealer that can reseal (no envelope: no secret
// can have been stored).
func (s *Service) SecretsRewrapper() contracts.SealedRewrapper {
	r, ok := s.webhooks.secrets.(Resealer)
	if !ok || r == nil {
		return nil
	}
	return NewSecretsRewrapper(s.store, r)
}

// isNil reports whether v is nil or an interface holding a nil pointer,
// map, slice, channel or function.
func isNil(v any) bool {
	if v == nil {
		return true
	}
	switch rv := reflect.ValueOf(v); rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func, reflect.Interface:
		return rv.IsNil()
	}
	return false
}

// Name implements contracts.SealedRewrapper.
func (SecretsRewrapper) Name() string { return "ws3/webhook_endpoints" }

// RowKeys are "webhook_endpoints/<id>/hmac_secret", the cursor and the
// entries of Failed; they hold no secret.
const (
	secretRowPrefix = "webhook_endpoints/"
	secretRowSuffix = "/hmac_secret"
)

func secretRowKey(id string) string { return secretRowPrefix + id + secretRowSuffix }

func endpointIDFromRowKey(key string) (string, error) {
	if key == "" {
		return "", nil
	}
	id, ok := strings.CutPrefix(key, secretRowPrefix)
	if ok {
		id, ok = strings.CutSuffix(id, secretRowSuffix)
	}
	if !ok || !resourceIDPattern.MatchString(id) {
		return "", fmt.Errorf("ws3/webhook_endpoints: cursor %q is not a RowKey of this rewrapper", key)
	}
	return id, nil
}

// rowFailure reports whether a Reseal error concerns only this value: it
// cannot be opened (envelope.ErrDecrypt, also for a malformed value) or it
// is wrapped under a master key the provider does not have. The envelope
// has no sentinel for an unknown key, so the messages of the software and
// PKCS#11 providers are matched, as in WS1's rewrapper.
func rowFailure(err error) bool {
	if errors.Is(err, envelope.ErrDecrypt) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "envelope: unknown master key") || strings.Contains(msg, "envelope: found 0 AES keys labeled")
}

// RewrapSealed implements contracts.SealedRewrapper.
func (r SecretsRewrapper) RewrapSealed(ctx context.Context, req contracts.RewrapRequest) (contracts.RewrapResult, error) {
	if r.store == nil || r.resealer == nil {
		return contracts.RewrapResult{}, errors.New("ws3/webhook_endpoints: rewrapper without store or envelope")
	}
	if req.Batch <= 0 || req.Target == "" {
		return contracts.RewrapResult{}, fmt.Errorf("ws3/webhook_endpoints: invalid rewrap request (batch %d)", req.Batch)
	}
	after, err := endpointIDFromRowKey(req.After)
	if err != nil {
		return contracts.RewrapResult{}, err
	}
	rows, err := r.store.SealedSecrets(ctx, after, req.Batch)
	if err != nil {
		return contracts.RewrapResult{}, fmt.Errorf("ws3/webhook_endpoints: %w", err)
	}
	var res contracts.RewrapResult
	for _, row := range rows {
		out, changed, err := r.resealer.Reseal(ctx, row.Sealed, endpointSecretAAD(row.EndpointID), req.Target)
		switch {
		case ctx.Err() != nil:
			return contracts.RewrapResult{}, fmt.Errorf("ws3/webhook_endpoints: %w", ctx.Err())
		case err != nil && !errors.Is(err, envelope.ErrNotTargetKey) && rowFailure(err):
			res.Failed = append(res.Failed, secretRowKey(row.EndpointID))
			continue
		case err != nil:
			// Whole-call conditions (ErrNotTargetKey, an unreachable token):
			// the job retries the same request.
			return contracts.RewrapResult{}, fmt.Errorf("ws3/webhook_endpoints: %w", err)
		case !changed:
			continue
		}
		ok, err := r.store.ReplaceSealedSecret(ctx, row.EndpointID, row.Sealed, out)
		if err != nil {
			return contracts.RewrapResult{}, fmt.Errorf("ws3/webhook_endpoints: %w", err)
		}
		if ok {
			res.Rewrapped++
		}
	}
	if len(rows) == req.Batch {
		res.Next = secretRowKey(rows[len(rows)-1].EndpointID)
	}
	if res.Remaining, err = r.store.CountSecretsNotUnder(ctx, req.Target); err != nil {
		return contracts.RewrapResult{}, fmt.Errorf("ws3/webhook_endpoints: %w", err)
	}
	return res, nil
}
