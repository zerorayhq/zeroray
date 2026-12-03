package contracts_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
)

// TestNormalizeIdentifier_FR_ADM_05 checks the normalisation of ADR-0069
// decision 5: NFC, simple case folding, surrounding white space removed,
// and no full or Turkic folding.
func TestNormalizeIdentifier_FR_ADM_05(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"  \t ", ""},
		{" Alice@Example.TEST \n", "alice@example.test"},
		{"José", "josé"},      // NFC composes e + combining acute
		{"JOSÉ", "josé"},       // precomposed upper case folds
		{"STRASSE", "strasse"}, // plain ASCII
		{"Straße", "straße"},   // no full folding: ß stays
		{"ẞ", "ß"},             // capital sharp s folds simply to ß
		{"K", "k"},             // K
		{"K", "k"},             // Kelvin sign is in the class of k
		{"Σςσ", "σσσ"},         // final sigma folds with sigma
		{"İ", "İ"},             // dotted capital I: no Turkic mapping
		{"I", "i"},
	}
	for _, c := range cases {
		if got := contracts.NormalizeIdentifier(c.in); got != c.want {
			t.Errorf("NormalizeIdentifier(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestNormalizeIdentifier_EqualFold_FR_ADM_05 checks that normalisation
// yields the equivalence of simple case folding: two runes normalise to the
// same value exactly when strings.EqualFold says they are equal.
func TestNormalizeIdentifier_EqualFold_FR_ADM_05(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if unicode.SimpleFold(r) == r {
			continue
		}
		n := contracts.NormalizeIdentifier(string(r))
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if m := contracts.NormalizeIdentifier(string(f)); m != n || !strings.EqualFold(string(r), string(f)) {
				t.Fatalf("U+%04X and U+%04X share a simple case-folding class but normalise to %q and %q", r, f, n, m)
			}
		}
		if contracts.NormalizeIdentifier(n) != n {
			t.Fatalf("NormalizeIdentifier is not idempotent for U+%04X", r)
		}
	}
}

// TestSamePerson_FR_ADM_05 checks the self-decision rule of ADR-0069
// decision 5.
func TestSamePerson_FR_ADM_05(t *testing.T) {
	base := contracts.PersonIdentity{UserID: "u1", IdpID: "idp-a", PersonKey: "pk-1", Email: "a@example.test", Username: "alice"}
	cases := []struct {
		name string
		b    contracts.PersonIdentity
		want bool
	}{
		{"same users.id", contracts.PersonIdentity{UserID: "u1"}, true},
		{"same users.id across providers", contracts.PersonIdentity{UserID: "u1", IdpID: "idp-b"}, true},
		{"same provider and person_key", contracts.PersonIdentity{UserID: "u2", IdpID: "idp-a", PersonKey: "pk-1"}, true},
		{"same provider and email", contracts.PersonIdentity{UserID: "u2", IdpID: "idp-a", Email: "a@example.test"}, true},
		{"same provider and username", contracts.PersonIdentity{UserID: "u2", IdpID: "idp-a", Username: "alice"}, true},
		{"same email in another provider", contracts.PersonIdentity{UserID: "u2", IdpID: "idp-b", PersonKey: "pk-1", Email: "a@example.test", Username: "alice"}, false},
		{"same provider, nothing shared", contracts.PersonIdentity{UserID: "u2", IdpID: "idp-a", PersonKey: "pk-2", Email: "b@example.test", Username: "bob"}, false},
		{"same provider, all empty", contracts.PersonIdentity{UserID: "u2", IdpID: "idp-a"}, false},
	}
	for _, c := range cases {
		if got := contracts.SamePerson(base, c.b); got != c.want {
			t.Errorf("%s: SamePerson = %v, want %v", c.name, got, c.want)
		}
		if got := contracts.SamePerson(c.b, base); got != c.want {
			t.Errorf("%s (swapped): SamePerson = %v, want %v", c.name, got, c.want)
		}
	}
	empty := contracts.PersonIdentity{}
	if contracts.SamePerson(empty, empty) {
		t.Error("two empty identities must not match")
	}
	if contracts.SamePerson(contracts.PersonIdentity{IdpID: "idp-a"}, contracts.PersonIdentity{IdpID: "idp-a"}) {
		t.Error("identities with only a provider must not match")
	}
	if base.HasPersonKey() != true || (contracts.PersonIdentity{}).HasPersonKey() {
		t.Error("HasPersonKey")
	}
}

// TestUserReaderFake_FR_ADM_05 checks fakes.UserReader against the
// contract: normalised values, ErrNotFound for unknown IDs, unknown IDs left
// out of the batch read, and error injection.
func TestUserReaderFake_FR_ADM_05(t *testing.T) {
	ctx := context.Background()
	f := &fakes.UserReader{}
	var r contracts.UserReader = f
	f.Add(contracts.PersonIdentity{UserID: "u1", IdpID: "idp-a", Email: " A@Example.TEST ", Username: "Alice"})

	p, err := r.PersonIdentity(ctx, "u1")
	if err != nil || p.Email != "a@example.test" || p.Username != "alice" || p.HasPersonKey() {
		t.Fatalf("PersonIdentity(u1) = %+v, %v", p, err)
	}
	if _, err := r.PersonIdentity(ctx, "break-glass"); !errors.Is(err, contracts.ErrNotFound) {
		t.Fatalf("unknown ID: err = %v, want ErrNotFound", err)
	}
	m, err := r.PersonIdentities(ctx, []string{"u1", "u2"})
	if err != nil || len(m) != 1 || m["u1"].UserID != "u1" {
		t.Fatalf("PersonIdentities = %+v, %v", m, err)
	}
	if m, err := r.PersonIdentities(ctx, nil); err != nil || m == nil {
		t.Fatalf("PersonIdentities(nil) = %v, %v; want empty non-nil map", m, err)
	}
	if got := f.Calls(); len(got) != 4 {
		t.Fatalf("Calls = %v", got)
	}
	f.Err = errors.New("boom")
	if _, err := r.PersonIdentity(ctx, "u1"); err == nil || errors.Is(err, contracts.ErrNotFound) {
		t.Fatalf("injected error: err = %v", err)
	}
}
