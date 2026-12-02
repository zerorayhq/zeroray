package identity

import "context"

// ActiveSessions returns the number of active portal (user) sessions in the
// shared session store: not ended and within both the idle timeout and the
// absolute lifetime. It feeds zeroray_controlplane_sessions_active
// (FR-MON-02, api/spec/observability.md section 2.2) through the
// observability service's SessionCounter option (#139). Every replica
// reports the same count, so the dashboard takes the maximum (ADR-0030).
// The filter matches sessions_active_expiry_idx, so the count does not scan
// ended sessions, which are kept.
func (s *Service) ActiveSessions(ctx context.Context) (int, error) {
	now := s.now()
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM sessions
		WHERE kind = 'portal' AND ended_at IS NULL AND LEAST(idle_expires_at, expires_at) > $1`, now).Scan(&n)
	return n, err
}
