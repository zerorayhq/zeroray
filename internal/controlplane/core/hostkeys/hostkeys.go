// Package hostkeys implements the control plane side of SSH host key
// pinning on first use (ADR-0050, section 5.6): the pinned key's stored
// representation, and the handler of the SshHostKeyReport a data plane
// relays from a ray (IF-2 TelemetryEvent.ssh_host_key_report). The
// handler pins a key only after every check of ADR-0050 decision 5 passes;
// a report that fails a check is dropped and logged with the failed check
// and writes no audit event.
package hostkeys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/contracts/hostkey"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// Sources of a pinned key (Admin API `remote.ssh_host_key.source`).
const (
	SourceFirstUse = "first_use"
	SourceAdmin    = "admin"
)

// PinnedKey is the stored and Admin API representation of a pinned key
// (`remote.ssh_host_key`).
type PinnedKey struct {
	Algorithm         string `json:"algorithm"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	PublicKey         string `json:"public_key"`
	Source            string `json:"source"`
	PinnedAt          string `json:"pinned_at"`
}

// NewPinnedKey returns the representation of k, given in known_hosts form as
// publicKey, pinned from source at at.
func NewPinnedKey(k hostkey.Key, publicKey, source string, at time.Time) PinnedKey {
	return PinnedKey{
		Algorithm:         k.Type,
		FingerprintSHA256: k.Fingerprint(),
		PublicKey:         publicKey,
		Source:            source,
		PinnedAt:          at.UTC().Format(time.RFC3339),
	}
}

// ParsePinnedKey reads a stored `ssh_host_key` value: ok is false when no key
// is pinned (absent or null).
func ParsePinnedKey(raw json.RawMessage) (p PinnedKey, k hostkey.Key, ok bool, err error) {
	if len(raw) == 0 || string(raw) == "null" {
		return PinnedKey{}, hostkey.Key{}, false, nil
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return PinnedKey{}, hostkey.Key{}, false, err
	}
	k, err = hostkey.Parse(p.PublicKey)
	if err != nil {
		return PinnedKey{}, hostkey.Key{}, false, err
	}
	return p, k, true, nil
}

// Skews of ADR-0050 decision 5.
const (
	// GrantExpirySkew is how long after its exp a grant still pins.
	GrantExpirySkew = 30 * time.Second
	// ObservedSkew bounds observed_at around the grant's iat and the
	// report's arrival (ray clock skew).
	ObservedSkew = 30 * time.Second
	// SupersededGrace is how long after a renewal superseded the signing
	// certificate a report observed then is still accepted.
	SupersededGrace = 60 * time.Second
)

// Result is what the handler did with a report.
type Result int

const (
	// Dropped: a check failed (or the lookup was unavailable); nothing
	// changed and nothing was audited.
	Dropped Result = iota
	// Pinned: the key was pinned, audited and a revision published.
	Pinned
	// Unchanged: the report carries the pinned key.
	Unchanged
	// Mismatch: the report carries another key; audited.
	Mismatch
	// MismatchSuppressed: another key, not audited because a mismatch of
	// this application was audited less than 10 minutes ago.
	MismatchSuppressed
)

func (r Result) String() string {
	return [...]string{"dropped", "pinned", "unchanged", "mismatch", "mismatch_suppressed"}[r]
}

// Handler checks and applies relayed SSH host key reports (ADR-0050
// decisions 5 and 6).
type Handler struct {
	Store *store.Store
	// Grants finds the stream's grant (WS3).
	Grants contracts.GrantLookup
	// Certificates finds the ray certificate that signed (WS11,
	// #169). Until it is set every report is dropped: the signature cannot
	// be checked, so nothing is pinned (fail closed).
	Certificates contracts.IssuedCertificateLookup
	// Audited is called after an audit event was committed to the outbox,
	// to wake its forwarder; may be nil.
	Audited func()
	// Now returns the arrival time of a report; nil means time.Now.
	Now    func() time.Time
	Logger *slog.Logger
}

// report is one report on its way through the checks.
type report struct {
	rayID   string
	msg     *edgev1.SshHostKeyReport
	arrival time.Time
	signed  hostkey.Report
	key     hostkey.Key
	ray     store.Ray
	app     store.Application
	grant   contracts.IssuedGrant
}

// check is one named pinning rule. The checks run in order; a later check
// may rely on what an earlier one loaded.
type check struct {
	name string
	run  func(ctx context.Context, h *Handler, r *report) error
}

var checks = []check{
	{"format", checkFormat},
	{"certificate", checkCertificate},
	{"ray", checkRay},
	{"application", checkApplication},
	{"config_revision", checkConfigRevision},
	{"grant", checkGrant},
}

// errUnavailable marks a check that could not run (a lookup or the
// database failed); the report is dropped like any other.
var errUnavailable = errors.New("unavailable")

// Report handles one report relayed from the ray rayID
// (TelemetryEvent.relayed_from_ray_id). It never fails the
// telemetry stream: a report that fails a check is dropped and logged.
func (h *Handler) Report(ctx context.Context, rayID string, msg *edgev1.SshHostKeyReport) Result {
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	r := &report{rayID: rayID, msg: msg, arrival: now()}
	for _, c := range checks {
		if err := c.run(ctx, h, r); err != nil {
			h.logger().WarnContext(ctx, "ssh host key report dropped", "check", c.name, "error", err,
				"ray_id", rayID, "application_id", msg.GetApplicationId(), "grant_jti", msg.GetGrantJti(),
				"config_revision", msg.GetConfigRevision())
			return Dropped
		}
	}
	res, err := h.apply(ctx, r)
	if err != nil {
		h.logger().WarnContext(ctx, "ssh host key report dropped", "check", "pin", "error", err,
			"ray_id", rayID, "application_id", r.app.ID, "grant_jti", msg.GetGrantJti(),
			"config_revision", msg.GetConfigRevision())
		return Dropped
	}
	h.logger().InfoContext(ctx, "ssh host key report", "result", res.String(), "ray_id", rayID,
		"application_id", r.app.ID, "fingerprint_sha256", r.key.Fingerprint())
	return res
}

func (h *Handler) logger() *slog.Logger {
	if h.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return h.Logger
}

func checkFormat(_ context.Context, _ *Handler, r *report) error {
	m := r.msg
	switch {
	case r.rayID == "":
		return errors.New("not relayed from a ray")
	case !store.ValidID(m.GetApplicationId()):
		return errors.New("application_id is not an ID")
	case m.GetGrantJti() == "":
		return errors.New("grant_jti is empty")
	case m.GetObservedAt() == nil || m.GetObservedAt().CheckValid() != nil:
		return errors.New("observed_at is missing or invalid")
	case m.GetCertificateSerial() == "" || len(m.GetSignature()) == 0:
		return errors.New("certificate_serial or signature is empty")
	}
	k, err := hostkey.Parse(m.GetHostKey())
	if err != nil {
		return err
	}
	r.key = k
	r.signed = hostkey.Report{
		ApplicationID:     m.GetApplicationId(),
		GrantJTI:          m.GetGrantJti(),
		HostKey:           m.GetHostKey(),
		CertificateSerial: m.GetCertificateSerial(),
		ObservedAt:        m.GetObservedAt().AsTime(),
		ConfigRevision:    m.GetConfigRevision(),
	}
	return nil
}

// checkCertificate: the signature verifies with the issued certificate of
// certificate_serial, which belongs to the relaying ray, is not
// revoked, was valid at observed_at and, if superseded, was superseded
// less than SupersededGrace before observed_at.
func checkCertificate(ctx context.Context, h *Handler, r *report) error {
	if h.Certificates == nil {
		return fmt.Errorf("%w: no issued certificate lookup (WS11 #169)", errUnavailable)
	}
	c, err := h.Certificates.LookupIssuedCertificate(ctx, r.signed.CertificateSerial)
	if errors.Is(err, contracts.ErrCertificateNotFound) {
		return errors.New("unknown certificate serial")
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errUnavailable, err)
	}
	obs := r.signed.ObservedAt
	switch {
	case c.Certificate == nil:
		return errors.New("issued certificate has no leaf")
	case c.Role != "ray" || c.SubjectID != r.rayID:
		return errors.New("certificate does not belong to the relaying ray")
	case c.RevokedAt != nil:
		return errors.New("certificate is revoked")
	case obs.Before(c.Certificate.NotBefore) || obs.After(c.Certificate.NotAfter):
		return errors.New("certificate was not valid at observed_at")
	case c.SupersededAt != nil && !obs.Before(c.SupersededAt.Add(SupersededGrace)):
		return errors.New("certificate was superseded before observed_at")
	}
	return hostkey.Verify(r.signed, r.msg.GetSignature(), c.Certificate)
}

// checkRay: the relaying ray exists and is not revoked.
func checkRay(ctx context.Context, h *Handler, r *report) error {
	c, err := store.GetRay(ctx, h.Store.Pool, r.rayID, false)
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("unknown ray")
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errUnavailable, err)
	}
	if c.AdminState == store.RayRevoked || c.RevokedAt != nil {
		return errors.New("ray is revoked")
	}
	r.ray = c
	return nil
}

// checkApplication: the application is an SSH application of the
// ray's group.
func checkApplication(ctx context.Context, h *Handler, r *report) error {
	a, err := store.GetApplication(ctx, h.Store.Pool, r.signed.ApplicationID, false)
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("unknown application")
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errUnavailable, err)
	}
	switch {
	case a.Protocol != "ssh":
		return errors.New("not an SSH application")
	case a.RayGroupID != r.ray.RayGroupID:
		return errors.New("ray is not a member of the application's ray group")
	}
	r.app = a
	return nil
}

// checkConfigRevision: a report bound to a configuration revision
// (config_revision not 0) comes from a configuration at or after the
// application's last pin reset revision, so the ray dialed the target as
// it is since that reset (ADR-0050 decision 12). A report with
// config_revision 0 comes from a ray built before the field and is checked
// without this rule. The conditional write (apply) checks it again against
// the row it writes, so a reset that commits meanwhile is not missed.
func checkConfigRevision(_ context.Context, _ *Handler, r *report) error {
	return staleRevision(r.signed.ConfigRevision, r.app.SSHHostKeyResetRevision)
}

// staleRevision is the rule of checkConfigRevision for a report from
// revision rev and an application whose last pin reset is revision reset.
func staleRevision(rev, reset uint64) error {
	if rev != 0 && rev < reset {
		return fmt.Errorf("configuration revision %d is older than the last pin reset (revision %d)", rev, reset)
	}
	return nil
}

// checkGrant: grant_jti names a grant issued for the application and its
// group, not expired (with GrantExpirySkew) at arrival, and observed_at
// lies between its iat minus ObservedSkew and the arrival plus
// ObservedSkew. That the grant was issued after the last pin reset is
// part of the conditional write (apply).
func checkGrant(ctx context.Context, h *Handler, r *report) error {
	if h.Grants == nil {
		return fmt.Errorf("%w: no grant lookup", errUnavailable)
	}
	g, err := h.Grants.LookupGrant(ctx, r.signed.GrantJTI)
	if errors.Is(err, contracts.ErrGrantNotFound) {
		return errors.New("unknown grant")
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errUnavailable, err)
	}
	obs := r.signed.ObservedAt
	switch {
	case g.ApplicationID != r.app.ID:
		return errors.New("grant was issued for another application")
	case g.RayGroupID != r.app.RayGroupID:
		return errors.New("grant names another ray group")
	case r.arrival.After(g.ExpiresAt.Add(GrantExpirySkew)):
		return errors.New("grant expired")
	case obs.Before(g.IssuedAt.Add(-ObservedSkew)):
		return errors.New("observed_at is before the grant was issued")
	case obs.After(r.arrival.Add(ObservedSkew)):
		return errors.New("observed_at is after the report arrived")
	}
	r.grant = g
	return nil
}

// apply pins the key if none is pinned (conditional write, revision,
// system.host_key_pin), or compares it with the pinned key and audits a
// mismatch at most once per application per 10 minutes (decision 6).
func (h *Handler) apply(ctx context.Context, r *report) (Result, error) {
	pin, err := json.Marshal(NewPinnedKey(r.key, r.signed.HostKey, SourceFirstUse, r.arrival))
	if err != nil {
		return Dropped, err
	}
	res := Dropped
	err = h.Store.Tx(ctx, func(tx pgx.Tx) error {
		res = Dropped
		pinned, err := store.PinSSHHostKey(ctx, tx, r.app.ID, r.app.RayGroupID, pin, r.grant.IssuedAt, r.signed.ConfigRevision)
		if err != nil {
			return err
		}
		if pinned {
			if _, err := store.BumpRevision(ctx, tx, "ssh host key pinned"); err != nil {
				return err
			}
			res = Pinned
			return adminaudit.Append(ctx, tx, h.event(r, "host_key_pin", "success", nil))
		}
		cur, err := store.GetApplication(ctx, tx, r.app.ID, false)
		if err != nil {
			return err
		}
		var ro struct {
			SSHHostKey json.RawMessage `json:"ssh_host_key"`
		}
		if cur.RemoteOptions != nil {
			if err := json.Unmarshal(cur.RemoteOptions, &ro); err != nil {
				return err
			}
		}
		p, k, ok, err := ParsePinnedKey(ro.SSHHostKey)
		if err != nil {
			return fmt.Errorf("stored host key: %w", err)
		}
		switch {
		case cur.Protocol != "ssh" || cur.RayGroupID != r.app.RayGroupID:
			return errors.New("application changed while the report was checked")
		case !r.grant.IssuedAt.After(cur.SSHHostKeyResetAt):
			// The stream started before the last pin reset: its key says
			// nothing about the current target or pin, so it neither pins
			// nor counts as a mismatch, and cannot take the mismatch audit
			// slot (ADR-0050 decision 5).
			return errors.New("grant was issued before the last pin reset")
		case staleRevision(r.signed.ConfigRevision, cur.SSHHostKeyResetRevision) != nil:
			// The ray dialed the target from a configuration older than
			// the last pin reset: like a stale grant, neither a pin nor a
			// mismatch (ADR-0050 decision 12).
			return staleRevision(r.signed.ConfigRevision, cur.SSHHostKeyResetRevision)
		case !ok:
			// No key and a grant after the reset, yet the write did not
			// pin: a concurrent change; the next report decides.
			return errors.New("application changed while the report was checked")
		case k.Equal(r.key):
			res = Unchanged
			return nil
		}
		claimed, err := store.ClaimSSHHostKeyMismatchAudit(ctx, tx, r.app.ID)
		if err != nil {
			return err
		}
		if !claimed {
			res = MismatchSuppressed
			return nil
		}
		res = Mismatch
		return adminaudit.Append(ctx, tx, h.event(r, "host_key_mismatch", "failure", map[string]any{
			"pinned_fingerprint_sha256": p.FingerprintSHA256,
			"detected_by":               "report",
		}))
	})
	if err != nil {
		return Dropped, err
	}
	if (res == Pinned || res == Mismatch) && h.Audited != nil {
		h.Audited()
	}
	return res, nil
}

// event is a system.host_key_pin or system.host_key_mismatch event: actor
// the ray, target the application (IF-8).
func (h *Handler) event(r *report, action, outcome string, extra map[string]any) adminaudit.Event {
	details := map[string]any{"algorithm": r.key.Type, "fingerprint_sha256": r.key.Fingerprint()}
	for k, v := range extra {
		details[k] = v
	}
	return adminaudit.Event{
		ID:        store.NewID(),
		Time:      r.arrival.UTC().Format("2006-01-02T15:04:05.000Z"),
		Class:     "system",
		Action:    action,
		Outcome:   outcome,
		Actor:     adminaudit.Actor{Type: "ray", ID: r.rayID, Name: r.ray.Name},
		Target:    &adminaudit.Target{Type: "application", ID: r.app.ID, Name: r.app.Name},
		Component: "controlplane",
		Details:   details,
	}
}
