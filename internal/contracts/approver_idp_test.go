package contracts_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

func idp(id string, enabled, admin bool) adminapi.IdentityProvider {
	u := uuid.MustParse(id)
	p := adminapi.IdentityProvider{Id: &u, Enabled: enabled}
	if admin {
		p.AdminClient = &struct {
			ClientId        string `json:"client_id"`
			ClientSecretSet *bool  `json:"client_secret_set,omitempty"`
		}{ClientId: "zeroray-admin"}
	}
	return p
}

const (
	idpA = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71"
	idpB = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a72"
	idpC = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a73"
)

// TestEffectiveApproverIdp_FR_ADM_05 covers the approver identity provider
// of ADR-0069 decision 5 (amendment of issue #147): the configured provider
// while it exists and is enabled, otherwise none; without a setting, the
// only enabled provider that allows admin login.
func TestEffectiveApproverIdp_FR_ADM_05(t *testing.T) {
	cases := []struct {
		name       string
		configured string
		providers  []adminapi.IdentityProvider
		want       string
	}{
		{"unset, one provider with admin login", "", []adminapi.IdentityProvider{idp(idpA, true, true)}, idpA},
		{"unset, a portal-only provider does not count", "",
			[]adminapi.IdentityProvider{idp(idpA, true, true), idp(idpB, true, false)}, idpA},
		{"unset, a disabled provider does not count", "",
			[]adminapi.IdentityProvider{idp(idpA, false, true), idp(idpB, true, true)}, idpB},
		{"unset, two providers with admin login fail closed", "",
			[]adminapi.IdentityProvider{idp(idpA, true, true), idp(idpB, true, true)}, ""},
		{"unset, no provider with admin login", "", []adminapi.IdentityProvider{idp(idpA, true, false)}, ""},
		{"unset, no providers", "", nil, ""},
		{"configured among several", idpB,
			[]adminapi.IdentityProvider{idp(idpA, true, true), idp(idpB, true, true), idp(idpC, true, true)}, idpB},
		{"configured without admin_client fails closed, no fallback", idpB,
			[]adminapi.IdentityProvider{idp(idpA, true, true), idp(idpB, true, false)}, ""},
		{"configured but disabled fails closed, no fallback", idpB,
			[]adminapi.IdentityProvider{idp(idpA, true, true), idp(idpB, false, true)}, ""},
		{"configured but deleted fails closed, no fallback", idpC,
			[]adminapi.IdentityProvider{idp(idpA, true, true)}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := contracts.EffectiveApproverIdp(c.configured, c.providers); got != c.want {
				t.Fatalf("EffectiveApproverIdp(%q) = %q, want %q", c.configured, got, c.want)
			}
		})
	}
}

// TestApproverIdpRefusal_FR_ADM_05 checks the problem codes of the rule.
func TestApproverIdpRefusal_FR_ADM_05(t *testing.T) {
	cases := []struct{ effective, decider, want string }{
		{idpA, idpA, ""},
		{idpA, idpB, contracts.ProblemApproverIdpMismatch},
		{idpA, "", contracts.ProblemApproverIdpMismatch},
		{"", idpA, contracts.ProblemApproverIdpNotConfigured},
		{"", "", contracts.ProblemApproverIdpNotConfigured},
	}
	for _, c := range cases {
		if got := contracts.ApproverIdpRefusal(c.effective, c.decider); got != c.want {
			t.Errorf("ApproverIdpRefusal(%q, %q) = %q, want %q", c.effective, c.decider, got, c.want)
		}
	}
}

// pagedIdentities is an IdentityReader that serves one provider per page.
type pagedIdentities struct {
	contracts.IdentityReader
	items []adminapi.IdentityProvider
	stuck bool // repeat the first cursor forever
}

func (r pagedIdentities) ListIdentityProviders(_ context.Context, opts contracts.ListOptions) (contracts.Page[adminapi.IdentityProvider], error) {
	i := 0
	if opts.Cursor != "" {
		i, _ = strconv.Atoi(opts.Cursor)
	}
	page := contracts.Page[adminapi.IdentityProvider]{Items: r.items[i : i+1]}
	switch {
	case r.stuck:
		page.NextCursor = "1"
	case i+1 < len(r.items):
		page.NextCursor = strconv.Itoa(i + 1)
	}
	return page, nil
}

// TestAllIdentityProviders_FR_ADM_05: the rule sees every page, so a second
// provider with admin login on a later page makes the unset rule fail
// closed instead of approving through the provider of the first page.
func TestAllIdentityProviders_FR_ADM_05(t *testing.T) {
	r := pagedIdentities{items: []adminapi.IdentityProvider{
		idp(idpA, true, true), idp(idpB, true, false), idp(idpC, true, true),
	}}
	all, err := contracts.AllIdentityProviders(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("got %d providers, want 3", len(all))
	}
	first, _ := r.ListIdentityProviders(context.Background(), contracts.ListOptions{})
	if got := contracts.EffectiveApproverIdp("", first.Items); got != idpA {
		t.Fatalf("one page only: got %q, want %q (the trap the helper avoids)", got, idpA)
	}
	if got := contracts.EffectiveApproverIdp("", all); got != "" {
		t.Fatalf("all pages: got %q, want none", got)
	}
	if _, err := contracts.AllIdentityProviders(context.Background(), pagedIdentities{items: r.items, stuck: true}); err == nil {
		t.Fatal("a repeated cursor must fail instead of looping")
	}
}
