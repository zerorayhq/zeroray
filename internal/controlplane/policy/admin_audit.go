package policy

import (
	"context"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// Admin audit of WS3's Admin API areas (FR-AUD-02, #194): every change of
// a policy or webhook endpoint writes an IF-8 admin event with the before
// and after API representations. The handler builds the event and carries
// it in the context of the store write; PGStore appends it to WS1's audit
// outbox in the same transaction as the change, so a committed change is
// always audited and a failed append rolls the change back. WS1's
// forwarder moves the outbox to the audit store. MemoryStore, used only
// in tests, ignores the event.

type adminAuditKey struct{}

// withAdminAudit builds the admin event of a change and returns ctx
// carrying it for the store write.
func withAdminAudit(ctx context.Context, action string, target adminaudit.Target, before, after any, extra map[string]any) (context.Context, error) {
	ev, err := adminaudit.New(ctx, action, target, before, after, extra)
	if err != nil {
		return nil, err
	}
	return context.WithValue(ctx, adminAuditKey{}, ev), nil
}

// appendAdminAudit appends the admin event carried by ctx, if any, in tx.
func appendAdminAudit(ctx context.Context, tx store.Querier) error {
	ev, ok := ctx.Value(adminAuditKey{}).(adminaudit.Event)
	if !ok {
		return nil
	}
	return adminaudit.Append(ctx, tx, ev)
}

func policyTarget(r PolicyRecord) adminaudit.Target {
	return adminaudit.Target{Type: "policy", ID: r.ID, Name: r.Name}
}

func endpointTarget(e EndpointRecord) adminaudit.Target {
	return adminaudit.Target{Type: "webhook_endpoint", ID: e.ID, Name: e.Name}
}

// endpointAudit is the API representation of an endpoint without its
// health, which the service updates on its own and is no admin change.
// It never holds the HMAC secret, only whether one is set.
func endpointAudit(e EndpointRecord) adminapi.WebhookEndpoint {
	out := endpointToAPI(e)
	out.Health = nil
	return out
}

// secretsSet names the replaced secrets of a change, never their values.
func secretsSet(secret *string) map[string]any {
	if secret == nil {
		return nil
	}
	return map[string]any{"secrets_set": []string{"hmac_secret"}}
}
