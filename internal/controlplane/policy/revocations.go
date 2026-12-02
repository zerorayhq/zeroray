package policy

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// revocationPoll is how often a WatchRevocations stream reads the store for
// revocations written by other control plane replicas; well inside the
// 10-second target of FR-POL-07.
const revocationPoll = time.Second

// replicaClockAllowance is the largest clock difference allowed between
// control plane replicas (api/spec/access-grant.md section 3, ADR-0010).
const replicaClockAllowance = 2 * time.Second

// Revocations stores revocations and streams them to data planes. It
// implements contracts.GrantRevoker.
type Revocations struct {
	store    Store
	sessions contracts.SessionReader // WS2, token hashes of sessions
	now      func() time.Time
	log      *slog.Logger

	mu      sync.Mutex
	waiters map[chan struct{}]struct{}
}

var _ contracts.GrantRevoker = (*Revocations)(nil)

// NewRevocations returns a Revocations.
func NewRevocations(store Store, sessions contracts.SessionReader, now func() time.Time, log *slog.Logger) *Revocations {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &Revocations{store: store, sessions: sessions, now: now, log: log, waiters: map[chan struct{}]struct{}{}}
}

// ParseRevocationReason maps a reason string such as "logout" or
// "session_terminated" to the IF-2 enum; unknown strings map to
// REVOCATION_REASON_UNSPECIFIED, which data planes still apply.
func ParseRevocationReason(s string) edgev1.RevocationReason {
	v, ok := edgev1.RevocationReason_value["REVOCATION_REASON_"+strings.ToUpper(strings.TrimSpace(s))]
	if !ok {
		return edgev1.RevocationReason_REVOCATION_REASON_UNSPECIFIED
	}
	return edgev1.RevocationReason(v)
}

// scopeRevokedAt is the revoked_at of a session, user or application scope:
// the commit time rounded up to the next whole second plus the replica clock
// allowance (api/spec/access-grant.md section 3).
func scopeRevokedAt(commit time.Time) time.Time {
	t := commit.UTC()
	if r := t.Truncate(time.Second); !r.Equal(t) {
		t = r.Add(time.Second)
	}
	return t.Add(replicaClockAllowance)
}

// scope builds a session, user or application revocation committed now.
func (r *Revocations) scope(kind, target string, tokenHash []byte, reason edgev1.RevocationReason) RevocationRecord {
	at := scopeRevokedAt(r.now())
	keep := at.Add(grant.ScopeRetention)
	return RevocationRecord{Kind: kind, Target: target, SessionTokenSHA256: tokenHash, Reason: int32(reason), RevokedAt: at, KeepUntil: &keep}
}

func (r *Revocations) insertScope(ctx context.Context, kind, target string, tokenHash []byte, reason edgev1.RevocationReason) error {
	_, err := r.store.InsertRevocation(ctx, r.scope(kind, target, tokenHash, reason))
	if err != nil {
		return err
	}
	r.log.InfoContext(ctx, "grants revoked", "scope", kind, "id", target, "reason", reason.String())
	r.wake()
	return nil
}

// RevokeSession implements contracts.GrantRevoker. The revocation names the
// session by its token hash, which WS2 keeps (SessionReader.SessionTokenHash);
// an unknown session ID holds no grants, so there is nothing to revoke.
func (r *Revocations) RevokeSession(ctx context.Context, sessionID, reason string) error {
	h, err := r.sessions.SessionTokenHash(ctx, sessionID)
	if errors.Is(err, contracts.ErrNotFound) {
		r.log.WarnContext(ctx, "session revocation for an unknown session", "session_id", sessionID)
		return nil
	}
	if err != nil {
		return err
	}
	return r.insertScope(ctx, TargetSession, sessionID, h[:], ParseRevocationReason(reason))
}

// RevokeUser implements contracts.GrantRevoker.
func (r *Revocations) RevokeUser(ctx context.Context, userID, reason string) error {
	return r.insertScope(ctx, TargetUser, userID, nil, ParseRevocationReason(reason))
}

// RevokeApplication revokes every grant of an application issued up to now,
// for policy and application changes (FR-POL-07).
func (r *Revocations) RevokeApplication(ctx context.Context, applicationID string, reason edgev1.RevocationReason) error {
	return r.insertScope(ctx, TargetApplication, applicationID, nil, reason)
}

// RevokeGrant revokes one grant until its expiry plus the longest degraded
// grace and the skew (ADR-0042).
func (r *Revocations) RevokeGrant(ctx context.Context, jti string, expiresAt time.Time, reason edgev1.RevocationReason) error {
	keep := expiresAt.Add(grant.GrantRetention)
	if _, err := r.store.InsertRevocation(ctx, RevocationRecord{
		Kind: TargetGrant, Target: jti, Reason: int32(reason), RevokedAt: r.now().UTC().Truncate(time.Second), KeepUntil: &keep,
	}); err != nil {
		return err
	}
	r.wake()
	return nil
}

// RevokeRay implements contracts.GrantRevoker. Ray revocations
// have no end (FR-CON-05).
func (r *Revocations) RevokeRay(ctx context.Context, rayID, reason string) error {
	rs := ParseRevocationReason(reason)
	if rs == edgev1.RevocationReason_REVOCATION_REASON_UNSPECIFIED {
		rs = edgev1.RevocationReason_REVOCATION_REASON_RAY_REVOKED
	}
	if _, err := r.store.InsertRevocation(ctx, RevocationRecord{
		Kind: TargetRay, Target: rayID, Reason: int32(rs), RevokedAt: r.now().UTC().Truncate(time.Second),
	}); err != nil {
		return err
	}
	r.wake()
	return nil
}

func (r *Revocations) wake() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for ch := range r.waiters {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (r *Revocations) subscribe() (chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	r.mu.Lock()
	r.waiters[ch] = struct{}{}
	r.mu.Unlock()
	return ch, func() {
		r.mu.Lock()
		delete(r.waiters, ch)
		r.mu.Unlock()
	}
}

// ToProto converts a stored revocation to IF-2.
func (rec RevocationRecord) ToProto() *edgev1.Revocation {
	p := &edgev1.Revocation{
		Sequence:  rec.Sequence,
		Reason:    edgev1.RevocationReason(rec.Reason),
		RevokedAt: timestamppb.New(rec.RevokedAt),
	}
	if rec.KeepUntil != nil {
		p.KeepUntil = timestamppb.New(*rec.KeepUntil)
	}
	switch rec.Kind {
	case TargetSession:
		p.Target = &edgev1.Revocation_SessionTokenSha256{SessionTokenSha256: rec.SessionTokenSHA256}
		p.SessionId = rec.Target
	case TargetUser:
		p.Target = &edgev1.Revocation_UserId{UserId: rec.Target}
	case TargetApplication:
		p.Target = &edgev1.Revocation_ApplicationId{ApplicationId: rec.Target}
	case TargetGrant:
		p.Target = &edgev1.Revocation_GrantJti{GrantJti: rec.Target}
	case TargetRay:
		p.Target = &edgev1.Revocation_RayId{RayId: rec.Target}
	}
	return p
}

// Watch serves WatchRevocations: every revocation still in effect and
// replay_complete, then live revocations until ctx ends. The replay ignores
// after_sequence, which the contract allows: sequences can commit out of
// order, so a revocation below the data plane's last sequence may still be
// new to it. Revocations committed by any replica reach the stream
// within revocationPoll. Revocations are tracked by sequence, so one that
// commits out of sequence order is still sent.
func (r *Revocations) Watch(ctx context.Context, send func(*edgev1.WatchRevocationsResponse) error) error {
	wake, unsubscribe := r.subscribe()
	defer unsubscribe()
	sent := map[uint64]bool{}
	first := true
	t := time.NewTicker(revocationPoll)
	defer t.Stop()
	for {
		active, err := r.store.ActiveRevocations(ctx, r.now())
		if err != nil {
			return err
		}
		msg := &edgev1.WatchRevocationsResponse{ReplayComplete: first}
		live := map[uint64]bool{}
		for _, rec := range active {
			live[rec.Sequence] = true
			if sent[rec.Sequence] {
				continue
			}
			sent[rec.Sequence] = true
			msg.Revocations = append(msg.Revocations, rec.ToProto())
		}
		// Forget entries that left the active set.
		for s := range sent {
			if !live[s] {
				delete(sent, s)
			}
		}
		if first || len(msg.Revocations) > 0 {
			if err := send(msg); err != nil {
				return err
			}
		}
		first = false
		select {
		case <-ctx.Done():
			return nil
		case <-wake:
		case <-t.C:
		}
	}
}
