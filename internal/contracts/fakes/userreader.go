package fakes

import (
	"context"
	"sync"

	"github.com/zerorayhq/zeroray/internal/contracts"
)

// UserReader is an in-memory contracts.UserReader for tests of workstreams
// that read person identities (WS3, issue #137). Add stores identities;
// reads return them with Email and Username normalised by
// contracts.NormalizeIdentifier, as the contract requires. Any ID that was
// not added is unknown (ErrNotFound, or left out of PersonIdentities). The
// zero value is ready to use.
type UserReader struct {
	mu    sync.Mutex
	users map[string]contracts.PersonIdentity
	calls []string
	// Err, when set, is returned by every read instead of an answer.
	Err error
}

var _ contracts.UserReader = (*UserReader)(nil)

// Add stores identities by UserID, replacing earlier ones with the same ID.
func (u *UserReader) Add(ids ...contracts.PersonIdentity) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.users == nil {
		u.users = make(map[string]contracts.PersonIdentity)
	}
	for _, p := range ids {
		p.Email, p.Username = contracts.NormalizeIdentifier(p.Email), contracts.NormalizeIdentifier(p.Username)
		u.users[p.UserID] = p
	}
}

// Calls returns every user ID requested so far, in order.
func (u *UserReader) Calls() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.calls...)
}

// PersonIdentity implements contracts.UserReader.
func (u *UserReader) PersonIdentity(ctx context.Context, userID string) (contracts.PersonIdentity, error) {
	m, err := u.PersonIdentities(ctx, []string{userID})
	if err != nil {
		return contracts.PersonIdentity{}, err
	}
	p, ok := m[userID]
	if !ok {
		return contracts.PersonIdentity{}, contracts.ErrNotFound
	}
	return p, nil
}

// PersonIdentities implements contracts.UserReader.
func (u *UserReader) PersonIdentities(_ context.Context, userIDs []string) (map[string]contracts.PersonIdentity, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls = append(u.calls, userIDs...)
	if u.Err != nil {
		return nil, u.Err
	}
	out := make(map[string]contracts.PersonIdentity, len(userIDs))
	for _, id := range userIDs {
		if p, ok := u.users[id]; ok && id != "" {
			out[id] = p
		}
	}
	return out, nil
}
