package contracts

import (
	"context"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Person identity for the self-decision rule of access requests (FR-ADM-05,
// ADR-0069 decision 5, issue #137).
//
// One person can have several users records within one identity provider,
// because admin and portal logins use separate OIDC clients that may see
// different subjects. WS2 stores users.person_key, which identifies the
// person across those records, and exposes it with the normalised email and
// username through UserReader. WS3 compares two identities with SamePerson
// when an admin user approves or rejects a request and for allowed_actions.

// PersonIdentity is what the self-decision rule compares for one users
// record.
type PersonIdentity struct {
	// UserID is users.id; for an admin session it equals Principal.ID.
	UserID string
	// IdpID is the identity provider of the record.
	IdpID string
	// PersonKey is users.person_key, "" when NULL. A user without one can
	// neither request nor decide (403 person_key_missing).
	PersonKey string
	// Email and Username are normalised with NormalizeIdentifier; "" when
	// unknown.
	Email    string
	Username string
}

// HasPersonKey reports whether the record carries a person identifier.
func (p PersonIdentity) HasPersonKey() bool { return p.PersonKey != "" }

// SamePerson applies the self-decision rule of ADR-0069 decision 5: a and b
// are the same person when they have the same users.id, or the same
// identity provider and the same person_key, or the same identity provider
// and the same normalised email or the same normalised username. Empty
// values never match, and records of different identity providers match
// only by users.id. Email and Username are compared as given; UserReader
// returns them normalised.
func SamePerson(a, b PersonIdentity) bool {
	if a.UserID != "" && a.UserID == b.UserID {
		return true
	}
	if a.IdpID == "" || a.IdpID != b.IdpID {
		return false
	}
	eq := func(x, y string) bool { return x != "" && x == y }
	return eq(a.PersonKey, b.PersonKey) || eq(a.Email, b.Email) || eq(a.Username, b.Username)
}

// NormalizeIdentifier normalises an email address or username for the
// self-decision rule of ADR-0069 decision 5: Unicode NFC, then simple case
// folding, then surrounding white space removed. Two values match when
// their normalised forms are equal and not empty.
//
// Simple case folding (Unicode CaseFolding.txt, status C and S) maps each
// character to one representative of its case-folding class. The classes
// are the orbits of unicode.SimpleFold; the representative chosen here is
// the class's lower-case member where it has one, which yields exactly the
// equivalence of simple case folding (strings.EqualFold). Full folding
// (for example "ß" to "ss") and the Turkic dotted and dotless i mappings
// are not applied.
func NormalizeIdentifier(s string) string {
	s = norm.NFC.String(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		b.WriteRune(simpleFold(r))
	}
	return strings.TrimSpace(b.String())
}

// simpleFold returns the representative of r's simple case-folding class:
// the lower-case mapping of the class's smallest member when that mapping
// is in the class, otherwise the smallest member. The choice depends only
// on the class, so every member maps to the same rune.
func simpleFold(r rune) rune {
	if unicode.SimpleFold(r) == r {
		return r // no case variants
	}
	minimum := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f < minimum {
			minimum = f
		}
	}
	if l := unicode.ToLower(minimum); l != minimum && inFoldClass(l, minimum) {
		return l
	}
	return minimum
}

// inFoldClass reports whether r is in the simple case-folding class of c.
func inFoldClass(r, c rune) bool {
	for f := unicode.SimpleFold(c); ; f = unicode.SimpleFold(f) {
		if f == r {
			return true
		}
		if f == c {
			return false
		}
	}
}

// UserReader reads the person identity of users records (WS2, table users)
// for WS3's access request decisions (ADR-0069 decision 5).
//
// PersonIdentity returns the identity of one users record, or ErrNotFound
// for an unknown or malformed ID, including the break-glass principal,
// which has no users record. PersonIdentities returns the identities of
// several records keyed by users.id; unknown and malformed IDs are left
// out, and the map is never nil when the error is nil. Both return Email
// and Username normalised with NormalizeIdentifier and PersonKey "" when
// users.person_key is NULL.
type UserReader interface {
	PersonIdentity(ctx context.Context, userID string) (PersonIdentity, error)
	PersonIdentities(ctx context.Context, userIDs []string) (map[string]PersonIdentity, error)
}
