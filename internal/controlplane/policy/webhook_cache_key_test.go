package policy

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// authorizeWith is authorize for another application or request context.
func (h *webhookHarness) authorizeWith(t *testing.T, appID, ip, ua string) *edgev1.Decision {
	t.Helper()
	r, err := h.client.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: "tok-wh", ApplicationId: appID, Context: &edgev1.RequestContext{
		ClientIp: ip, UserAgent: ua, RequestId: "req-wh",
	}})
	if err != nil {
		t.Fatal(err)
	}
	return r.Decision
}

// waitDecisionWith is waitDecision for another application or request
// context.
func (h *webhookHarness) waitDecisionWith(t *testing.T, appID, ip, ua string, within time.Duration) *edgev1.Decision {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		d := h.authorizeWith(t, appID, ip, ua)
		if !pending(d) || time.Now().After(deadline) {
			return d
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waitCalls waits until the external system has received n calls.
func (h *webhookHarness) waitCalls(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for len(h.ext.calls()) < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
}

// TestWebhookVerdictCacheKeyedByRequestInputs is the regression test of
// issue #273 (FR-POL-05, ADR-0036 amendment of 2026-12-10): a cached
// verdict answers only decisions with the same request inputs as the call
// that produced it. Another application, client IP or user agent of the
// same user calls the external system again instead of reusing the
// verdict, on both stores.
func TestWebhookVerdictCacheKeyedByRequestInputs(t *testing.T) {
	forEachStore(t, func(t *testing.T, s Store) {
		h := newWebhookHarnessWith(t, s, "")
		h.svc.webhooks.pendingTimeout = 2 * time.Second
		// Only the first call allows; every later call denies, so a reused
		// verdict shows as a grant.
		var n atomic.Int32
		h.ext.setAnswer(func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			if n.Add(1) == 1 {
				_, _ = w.Write([]byte(`{"verdict":"allow","ttl":600}`))
				return
			}
			_, _ = w.Write([]byte(`{"verdict":"deny","ttl":600}`))
		})
		other := newAppID()
		h.apps.put(app(other, "billing", h.policy))

		if d := h.waitDecision(t, 3*time.Second); d.GetGrant() == nil {
			t.Fatalf("first application: %v, want a grant", d)
		}
		// Same inputs: the cached allow answers without a new call.
		if d := h.authorize(t); d.GetGrant() == nil {
			t.Fatalf("same inputs: %v, want the cached allow", d)
		}
		if got := len(h.ext.calls()); got != 1 {
			t.Fatalf("%d calls after the same inputs, want 1", got)
		}

		for i, c := range []struct {
			name, app, ip, ua string
		}{
			{"other application", other, exIP, uaChromeWin},
			{"other client IP", "", "203.0.113.99", uaChromeWin},
			{"other user agent", "", exIP, uaSafariMac},
		} {
			appID := c.app
			if appID == "" {
				appID = h.app
			}
			first := h.authorizeWith(t, appID, c.ip, c.ua)
			if !pending(first) {
				t.Fatalf("%s: first decision %v, want pending (the allow of another context must not be reused)", c.name, first)
			}
			h.waitCalls(t, i+2)
			calls := h.ext.calls()
			if len(calls) != i+2 {
				t.Fatalf("%s: %d calls, want %d", c.name, len(calls), i+2)
			}
			last := calls[len(calls)-1]
			if last.Application.Id.String() != appID || last.Context.ClientIp != c.ip || last.Context.UserAgent == nil || *last.Context.UserAgent != c.ua {
				t.Fatalf("%s: call body %+v", c.name, last)
			}
			if d := h.waitDecisionWith(t, appID, c.ip, c.ua, 3*time.Second); d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
				t.Fatalf("%s: decision %v, want the deny of its own call", c.name, d)
			}
		}
		// The first context keeps its own verdict.
		if d := h.authorize(t); d.GetGrant() == nil {
			t.Fatalf("first context after the others: %v, want its cached allow", d)
		}
	})
}

// TestWebhookTTLZeroIsNotCached is the regression test of issue #274
// (FR-POL-05, webhook.yaml "0 means do not cache", ADR-0036 amendment of
// 2026-12-10): a verdict with ttl 0, answered or pushed, is used by the
// one decision that waits on the call (the waiting page's retry) and by no
// later decision, even within the pending window.
func TestWebhookTTLZeroIsNotCached(t *testing.T) {
	t.Run("answered", func(t *testing.T) {
		forEachStore(t, func(t *testing.T, s Store) {
			h := newWebhookHarnessWith(t, s, "")
			// A pending window far longer than the test: the old behaviour
			// held the verdict for all of it.
			h.svc.webhooks.pendingTimeout = 30 * time.Second
			h.ext.setAnswer(func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"verdict":"allow","ttl":0}`)) })
			for i := 1; i <= 2; i++ {
				first := h.authorize(t)
				if !pending(first) {
					t.Fatalf("decision %d: %v, want pending (a ttl 0 verdict must not answer a later decision)", i, first)
				}
				h.waitCalls(t, i)
				if d := h.waitDecision(t, 3*time.Second); d.GetGrant() == nil {
					t.Fatalf("decision %d after the ttl 0 allow: %v, want a grant", i, d)
				}
				if got := len(h.ext.calls()); got != i {
					t.Fatalf("decision %d: %d calls, want %d", i, got, i)
				}
			}
		})
	})
	t.Run("pushed by decision", func(t *testing.T) {
		h := newWebhookHarness(t, "")
		h.svc.webhooks.pendingTimeout = 30 * time.Second
		h.ext.setAnswer(func(w http.ResponseWriter) { w.WriteHeader(http.StatusAccepted) })
		first := h.authorize(t)
		if !pending(first) {
			t.Fatalf("first decision %v", first)
		}
		h.waitCalls(t, 1)
		code, body := h.push(t, h.endpoint, `{"decision_id":"`+first.GetDenial().GetDecisionId()+`","verdict":"allow","ttl":0}`, nil)
		if code != 200 {
			t.Fatalf("push: %d %s", code, body)
		}
		if d := h.authorize(t); d.GetGrant() == nil {
			t.Fatalf("the waiting decision after the ttl 0 push: %v, want a grant", d)
		}
		if d := h.authorize(t); !pending(d) {
			t.Fatalf("a later decision: %v, want pending and a new call", d)
		}
		h.waitCalls(t, 2)
		if got := len(h.ext.calls()); got != 2 {
			t.Fatalf("%d calls, want 2", got)
		}
	})
}

// TestWebhookPushByUserAcrossInputs: a verdict pushed by user applies to
// every cached verdict of that user for the endpoint, whatever its request
// inputs, and a pushed deny also holds for inputs not seen before; a
// pushed allow never answers inputs the external system has not seen
// (webhook.yaml, issue #273).
func TestWebhookPushByUserAcrossInputs(t *testing.T) {
	h := newWebhookHarness(t, "")
	h.svc.webhooks.pendingTimeout = 2 * time.Second
	other := newAppID()
	h.apps.put(app(other, "billing", h.policy))
	if d := h.waitDecision(t, 3*time.Second); d.GetGrant() == nil {
		t.Fatalf("first application: %v", d)
	}
	user := `{"idp_id":"` + exIDP + `","subject":"subject-` + whUser + `"}`
	if code, body := h.push(t, h.endpoint, `{"user":`+user+`,"verdict":"deny"}`, nil); code != 200 {
		t.Fatalf("push deny: %d %s", code, body)
	}
	if d := h.authorize(t); d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
		t.Fatalf("cached inputs after a user deny: %v", d)
	}
	if d := h.authorizeWith(t, other, exIP, uaChromeWin); d.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_POLICY_DENIED {
		t.Fatalf("new inputs after a user deny: %v, want policy_denied without a call", d)
	}
	if got := len(h.ext.calls()); got != 1 {
		t.Fatalf("%d calls, want 1", got)
	}
	if code, body := h.push(t, h.endpoint, `{"user":`+user+`,"verdict":"allow"}`, nil); code != 200 {
		t.Fatalf("push allow: %d %s", code, body)
	}
	if d := h.authorize(t); d.GetGrant() == nil {
		t.Fatalf("cached inputs after a user allow: %v", d)
	}
	if d := h.authorizeWith(t, other, exIP, uaChromeWin); !pending(d) {
		t.Fatalf("new inputs after a user allow: %v, want pending and a call", d)
	}
}

// TestWebhookInputsDigest: the digest covers every decision-relevant field
// of the call body and none of the per-call fields (issue #273).
func TestWebhookInputsDigest(t *testing.T) {
	base := func() callInput {
		return callInput{
			decisionID: newID(), session: session(whSession, whUser, "grp-ops"), app: app(exApp, "crm", ""),
			client:    enricher{}.requestClient(&edgev1.RequestContext{ClientIp: exIP, UserAgent: uaChromeWin}),
			userAgent: uaChromeWin, at: time.Now(),
		}
	}
	ref := inputsDigest(base())
	same := base()
	same.decisionID, same.at = newID(), same.at.Add(time.Hour)
	if inputsDigest(same) != ref {
		t.Error("decision ID or time changed the digest")
	}
	for name, mod := range map[string]func(*callInput){
		"application": func(c *callInput) { c.app = app(newAppID(), "crm", "") },
		"hostname":    func(c *callInput) { c.app.Hostname = ptr("other.example.org") },
		"client IP":   func(c *callInput) { c.client.IP = clientAddr(&edgev1.RequestContext{ClientIp: "203.0.113.5"}) },
		"country":     func(c *callInput) { c.client.Country = "DE" },
		"user agent":  func(c *callInput) { c.userAgent = uaSafariMac },
		"os":          func(c *callInput) { c.client.OS = "macos" },
		"browser":     func(c *callInput) { c.client.Browser = nil },
		"groups":      func(c *callInput) { c.session = session(whSession, whUser, "grp-ops", "grp-admin") },
		"user":        func(c *callInput) { c.session = session(whSession, "0193a6f0-0000-7000-8000-00000000e299", "grp-ops") },
	} {
		c := base()
		mod(&c)
		if inputsDigest(c) == ref {
			t.Errorf("%s did not change the digest", name)
		}
	}
}
