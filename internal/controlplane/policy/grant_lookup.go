package policy

import (
	"context"
	"errors"

	"github.com/zerorayhq/zeroray/internal/contracts"
)

var _ contracts.GrantLookup = (*Service)(nil)

// LookupGrant implements contracts.GrantLookup on WS3's grant records. WS1
// uses it to check an SSH host key report before it pins a key: IssuedAt is
// the database clock read before the decision read the application, so WS1
// compares it with the application's pin reset stamped by the same clock
// (ADR-0050 decision 5, FR-ACC-06). An unknown or malformed jti returns
// contracts.ErrGrantNotFound.
func (s *Service) LookupGrant(ctx context.Context, jti string) (contracts.IssuedGrant, error) {
	if !resourceIDPattern.MatchString(jti) {
		return contracts.IssuedGrant{}, contracts.ErrGrantNotFound
	}
	g, err := s.store.GetGrant(ctx, jti)
	if errors.Is(err, contracts.ErrNotFound) {
		return contracts.IssuedGrant{}, contracts.ErrGrantNotFound
	}
	if err != nil {
		return contracts.IssuedGrant{}, err
	}
	return contracts.IssuedGrant{
		JTI: g.JTI, ApplicationID: g.ApplicationID, RayGroupID: g.RayGroupID,
		IssuedAt: g.IssuedAt.UTC(), ExpiresAt: g.ExpiresAt.UTC(),
	}, nil
}
