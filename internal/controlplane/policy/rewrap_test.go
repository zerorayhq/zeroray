package policy

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// TestSecretsRewrapper_FR_CRT_04: during master key rotation the webhook
// HMAC secrets move to the new master key through the
// contracts.SealedRewrapper of ADR-0046, so retiring the old key does not
// break any webhook (FR-CRT-04, NFR-SEC-04). It refuses to run before this
// replica switched to the target key, re-wraps in batches with a cursor,
// keeps each secret's plaintext and associated data, reports a value that
// cannot be opened in Failed and in Remaining without stopping the pass,
// and a second pass is a no-op. Runs on both stores.
func TestSecretsRewrapper_FR_CRT_04(t *testing.T) {
	forEachStore(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		kp, err := envelope.NewSoftwareProvider("k1", bytes.Repeat([]byte{7}, 32))
		if err != nil {
			t.Fatal(err)
		}
		env, err := envelope.New(kp)
		if err != nil {
			t.Fatal(err)
		}
		h := newHarnessWith(t, s, func(c *Config) { c.Secrets = env })
		t.Cleanup(h.svc.webhooks.close)
		var ids []string
		for _, name := range []string{"EDR", "MDM", "SIEM", "HR"} {
			r, err := h.svc.WebhookEndpointsHandlers().CreateWebhookEndpoint(adminCtx, adminapi.CreateWebhookEndpointRequestObject{Body: &adminapi.WebhookEndpointCreate{
				Name: name, Url: "https://" + strings.ToLower(name) + ".example.org/hook", HmacSecret: ptr(whSecret + name),
			}})
			if err != nil {
				t.Fatal(err)
			}
			ok, isOK := r.(adminapi.CreateWebhookEndpoint201JSONResponse)
			if !isOK {
				t.Fatalf("create %s: %s", name, problemDetail(r))
			}
			ids = append(ids, ok.Body.Id.String())
		}
		// An endpoint without a secret is not a row of this rewrapper.
		if r, _ := h.svc.WebhookEndpointsHandlers().CreateWebhookEndpoint(adminCtx, adminapi.CreateWebhookEndpointRequestObject{Body: &adminapi.WebhookEndpointCreate{
			Name: "No secret", Url: "https://none.example.org/hook",
		}}); r == nil {
			t.Fatal("create without secret")
		}
		secret := func(id string) []byte {
			e, err := s.GetEndpoint(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			return e.HMACSecret
		}
		// The last endpoint gets another endpoint's sealed secret: it does
		// not open with its own associated data.
		broken := ids[3]
		if ok, err := s.ReplaceSealedSecret(ctx, broken, secret(broken), secret(ids[0])); !ok || err != nil {
			t.Fatalf("corrupt: %v %v", ok, err)
		}

		rw := h.svc.SecretsRewrapper()
		if rw == nil || rw.Name() != "ws3/webhook_endpoints" {
			t.Fatalf("rewrapper %v", rw)
		}
		if err := kp.AddKey("k2", bytes.Repeat([]byte{9}, 32)); err != nil {
			t.Fatal(err)
		}
		if _, err := rw.RewrapSealed(ctx, contracts.RewrapRequest{Target: "k2", Batch: 2}); !errors.Is(err, envelope.ErrNotTargetKey) {
			t.Fatalf("before the switch: %v, want ErrNotTargetKey", err)
		}
		if err := kp.Rotate("k2"); err != nil {
			t.Fatal(err)
		}
		pass := func() (rewrapped int, failed []string, remaining, calls int) {
			req := contracts.RewrapRequest{Target: "k2", Batch: 2}
			for {
				res, err := rw.RewrapSealed(ctx, req)
				if err != nil {
					t.Fatal(err)
				}
				calls++
				rewrapped += res.Rewrapped
				failed = append(failed, res.Failed...)
				remaining = res.Remaining
				if res.Next == "" {
					return
				}
				req.After = res.Next
			}
		}
		n, failed, remaining, calls := pass()
		if n != 3 || len(failed) != 1 || failed[0] != "webhook_endpoints/"+broken+"/hmac_secret" || remaining != 1 || calls != 3 {
			t.Fatalf("pass: rewrapped %d failed %v remaining %d calls %d", n, failed, remaining, calls)
		}
		for i, id := range ids[:3] {
			sealed := secret(id)
			if k, _ := envelope.KeyIDOf(sealed); k != "k2" {
				t.Fatalf("endpoint %d still under %q", i, k)
			}
			pt, err := env.Open(ctx, sealed, endpointSecretAAD(id))
			if err != nil || !strings.HasPrefix(string(pt), whSecret) {
				t.Fatalf("secret of endpoint %d after the re-wrap: %v", i, err)
			}
		}
		// The endpoint revision (ETag) is unchanged: the plaintext is.
		if e, _ := s.GetEndpoint(ctx, ids[0]); e.Revision != 1 {
			t.Fatalf("revision %d after the re-wrap", e.Revision)
		}
		if n, failed, remaining, _ := pass(); n != 0 || len(failed) != 1 || remaining != 1 {
			t.Fatalf("second pass: rewrapped %d failed %v remaining %d", n, failed, remaining)
		}
		if _, err := rw.RewrapSealed(ctx, contracts.RewrapRequest{Target: "k2", Batch: 2, After: "applications/x/credentials"}); err == nil {
			t.Fatal("foreign cursor accepted")
		}
	})
}

// TestSecretsRewrapperNeedsEnvelope: without a sealer there are no
// secrets and no rewrapper (NFR-SEC-04).
func TestSecretsRewrapperNeedsEnvelope(t *testing.T) {
	if rw := newHarness(t, nil).svc.SecretsRewrapper(); rw != nil {
		t.Fatalf("rewrapper without envelope: %v", rw)
	}
}

// TestNewSecretsRewrapper_FR_CRT_04: the exported constructor builds the
// webhook secrets rewrapper from a store and the envelope alone, without
// a Service, as the retire-master-key command does (FR-CRT-04, ADR-0046,
// #168). Secrets stored through the service move to the new master key
// and still open with their associated data. A nil store or resealer
// gives no rewrapper. Runs on both stores.
func TestNewSecretsRewrapper_FR_CRT_04(t *testing.T) {
	forEachStore(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		kp, err := envelope.NewSoftwareProvider("k1", bytes.Repeat([]byte{7}, 32))
		if err != nil {
			t.Fatal(err)
		}
		env, err := envelope.New(kp)
		if err != nil {
			t.Fatal(err)
		}
		h := newHarnessWith(t, s, func(c *Config) { c.Secrets = env })
		t.Cleanup(h.svc.webhooks.close)
		r, err := h.svc.WebhookEndpointsHandlers().CreateWebhookEndpoint(adminCtx, adminapi.CreateWebhookEndpointRequestObject{Body: &adminapi.WebhookEndpointCreate{
			Name: "EDR", Url: "https://edr.example.org/hook", HmacSecret: ptr(whSecret),
		}})
		if err != nil {
			t.Fatal(err)
		}
		created, ok := r.(adminapi.CreateWebhookEndpoint201JSONResponse)
		if !ok {
			t.Fatalf("create: %s", problemDetail(r))
		}
		id := created.Body.Id.String()

		rw := NewSecretsRewrapper(s, env)
		if rw == nil || rw.Name() != "ws3/webhook_endpoints" {
			t.Fatalf("rewrapper %v", rw)
		}
		if err := kp.AddKey("k2", bytes.Repeat([]byte{9}, 32)); err != nil {
			t.Fatal(err)
		}
		if err := kp.Rotate("k2"); err != nil {
			t.Fatal(err)
		}
		res, err := rw.RewrapSealed(ctx, contracts.RewrapRequest{Target: "k2", Batch: 10})
		if err != nil || res.Rewrapped != 1 || res.Remaining != 0 || len(res.Failed) != 0 || res.Next != "" {
			t.Fatalf("rewrap %+v %v", res, err)
		}
		e, err := s.GetEndpoint(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if k, _ := envelope.KeyIDOf(e.HMACSecret); k != "k2" {
			t.Fatalf("secret still under %q", k)
		}
		if pt, err := env.Open(ctx, e.HMACSecret, endpointSecretAAD(id)); err != nil || string(pt) != whSecret {
			t.Fatalf("secret after the re-wrap: %v", err)
		}
	})
	var nilEnv *envelope.Envelope
	var nilPG *PGStore
	var nilMem *MemoryStore
	kp, err := envelope.NewSoftwareProvider("k1", bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		store    WebhookStore
		resealer Resealer
	}{
		"nil both":           {nil, nil},
		"nil resealer":       {NewMemoryStore(), nil},
		"nil store":          {nil, env},
		"typed nil envelope": {&PGStore{}, nilEnv},
		"typed nil PGStore":  {nilPG, env},
		"typed nil memory":   {nilMem, env},
	} {
		if rw := NewSecretsRewrapper(c.store, c.resealer); rw != nil {
			t.Errorf("%s: rewrapper %v", name, rw)
		}
	}
}
