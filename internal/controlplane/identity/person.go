package identity

import (
	"context"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/zerorayhq/zeroray/internal/contracts"
)

// Stable person identifier (priority L, FR-ADM-05, ADR-0069 decision 5).
//
// Admin and portal logins go through separate OIDC clients, and Entra ID
// (always) and Keycloak (with a pairwise subject mapper) issue a different
// sub per client, so one person can have two users records. users.person_key
// identifies the person across those records within one identity provider:
//
//   - Entra ID: "<tid>/<oid>", the same for every app registration in the
//     tenant. The ID token carries oid only with the profile scope, which an
//     Entra ID provider therefore must request.
//   - Keycloak: the value of the claim IdentityProvider.person_id_claim,
//     default sub.
//
// The key is rewritten at every portal and admin login and at every claim
// refresh. A login without the claim succeeds and stores NULL: the feature
// fails closed (no requests, no decisions), login never does.

// defaultPersonIDClaim is the person identifier claim of a Keycloak
// provider without person_id_claim.
const defaultPersonIDClaim = "sub"

// maxPersonKeyLen bounds a stored person_key in characters (the database
// check of migration 0031). A longer claim value is treated as missing.
const maxPersonKeyLen = 1024

// personIDClaim returns the effective person identifier claim of a
// Keycloak provider; it is empty for Entra ID, which uses tid and oid.
func personIDClaim(p *idpRow) string {
	if p.Type != providerKeycloak {
		return ""
	}
	if p.PersonIDClaim != nil {
		return *p.PersonIDClaim
	}
	return defaultPersonIDClaim
}

// personKeyFrom derives the person_key from the raw claims of a verified ID
// token or userinfo answer. It returns "" (stored as NULL) when the claims
// do not carry the identifier.
func personKeyFrom(p *idpRow, raw map[string]json.RawMessage) string {
	str := func(name string) string {
		var v string
		if b, ok := raw[name]; ok {
			_ = json.Unmarshal(b, &v)
		}
		return v
	}
	var key string
	switch p.Type {
	case providerEntra:
		// Both are GUIDs; Entra ID sends them in lower case, which is
		// enforced so that the pair compares exactly.
		tid, oid := strings.ToLower(strings.TrimSpace(str("tid"))), strings.ToLower(strings.TrimSpace(str("oid")))
		if tid == "" || oid == "" {
			return ""
		}
		key = tid + "/" + oid
	case providerKeycloak:
		key = str(personIDClaim(p))
	}
	// PostgreSQL text holds neither U+0000 nor invalid UTF-8; such a value is
	// treated as missing so that the login never fails on it.
	if strings.TrimSpace(key) == "" || utf8.RuneCountInString(key) > maxPersonKeyLen || !utf8.ValidString(key) ||
		strings.ContainsRune(key, 0) {
		return ""
	}
	return key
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

// PersonIdentity is what the self-decision rule of ADR-0069 decision 5
// compares for one users record. WS3 reads it through UserReader when an
// admin user approves or rejects an access request and for
// allowed_actions.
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
// only by users.id.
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

// UserReader reads the person identity of users records (WS2, table users)
// for WS3's access request decisions (ADR-0069 decision 5).
type UserReader struct{ s *Service }

// UserReader returns the reader of person identities.
func (s *Service) UserReader() *UserReader { return &UserReader{s: s} }

// PersonIdentity returns the person identity of one users record, or
// contracts.ErrNotFound for an unknown ID (for example the break-glass
// principal, which has no users record).
func (r *UserReader) PersonIdentity(ctx context.Context, userID string) (PersonIdentity, error) {
	m, err := r.PersonIdentities(ctx, []string{userID})
	if err != nil {
		return PersonIdentity{}, err
	}
	p, ok := m[userID]
	if !ok {
		return PersonIdentity{}, contracts.ErrNotFound
	}
	return p, nil
}

// PersonIdentities returns the person identities of several users records,
// keyed by users.id; unknown IDs are left out.
func (r *UserReader) PersonIdentities(ctx context.Context, userIDs []string) (map[string]PersonIdentity, error) {
	ids := make([]string, 0, len(userIDs))
	for _, id := range userIDs {
		if validUserID(id) {
			ids = append(ids, id)
		}
	}
	out := make(map[string]PersonIdentity, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := r.s.db.Query(ctx, `SELECT id, idp_id, coalesce(person_key, ''), email, username FROM users
		WHERE id = ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p PersonIdentity
		if err := rows.Scan(&p.UserID, &p.IdpID, &p.PersonKey, &p.Email, &p.Username); err != nil {
			return nil, err
		}
		p.Email, p.Username = NormalizeIdentifier(p.Email), NormalizeIdentifier(p.Username)
		out[p.UserID] = p
	}
	return out, rows.Err()
}

// validUserID accepts the canonical lower-case UUID form of users.id.
func validUserID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}
