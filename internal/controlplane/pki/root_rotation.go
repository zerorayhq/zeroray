package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// Component CA root rotation (section 5.11 "rotation is automatic", #52,
// ADR-0047). The component CA is a single-level root (MaxPathLen 0), so a new
// root cannot be cross-signed by the old one; it is distributed before it
// signs anything:
//
//  1. Publish: RotateComponentCA creates the new root in the token with
//     sign_from = now + CAPublishWindow (21 days). It is in the trust bundle,
//     the data plane configuration and every enrollment and renewal response
//     at once, while the old root keeps signing. Every ray renews
//     within 20 days and so learns the new root.
//  2. Switch: when sign_from passes, currentCA picks the new root; new leaves
//     and renewals come from it.
//  3. Retire: once every leaf of the old root has expired (the longest leaf
//     lifetime after the switch, plus skew) and no unexpired, unrevoked
//     certificate it issued is recorded, the old root leaves the bundle and
//     its token key is destroyed.
//
// MaintainComponentCA runs the automatic steps from the signer job: a
// rotation CARotateBefore the current root expires, and retirement.

const (
	// DefaultCAPublishWindow is how long a new root is trusted before it
	// signs: longer than the ray renewal point (two thirds of 30 days).
	DefaultCAPublishWindow = 21 * 24 * time.Hour
	// DefaultCARotateBefore starts an automatic rotation this long before
	// the current root expires.
	DefaultCARotateBefore = 365 * 24 * time.Hour
)

// Phases of a component CA root in ComponentCA.Phase.
const (
	CAPhasePublished = "published" // trusted, signs from SignFrom
	CAPhaseCurrent   = "current"   // signs new certificates
	CAPhasePrevious  = "previous"  // trusted until its leaves expire
	CAPhaseRetired   = "retired"   // removed from the bundle, key destroyed
	CAPhaseExpired   = "expired"   // past NotAfter
)

// ComponentCA describes one component CA root for the operator's status
// command and the dashboard.
type ComponentCA struct {
	ID       uuid.UUID
	KeyLabel string
	// Fingerprint is the hex SHA-256 of the DER certificate: the data plane
	// join pin (edge.join_ca_fingerprint, chart value).
	Fingerprint    string
	Subject        string
	CertificatePEM string
	NotBefore      time.Time
	NotAfter       time.Time
	SignFrom       time.Time
	Phase          string
	// RetireAfter is when a previous root may retire (previous roots only).
	RetireAfter *time.Time
	// ValidLeaves counts unexpired, unrevoked certificates it issued that
	// are recorded (previous roots only).
	ValidLeaves int
	RetiredAt   *time.Time
}

func rootFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

type caRow struct {
	id        uuid.UUID
	label     string
	der       []byte
	cert      *x509.Certificate
	signFrom  time.Time
	destroyed *time.Time
	// previous is the root that was current when a rotation created this
	// one; emergency marks an emergency rotation (ADR-0094).
	previous  *uuid.UUID
	emergency bool
}

func (s *Service) loadRoots(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}) ([]caRow, error) {
	rows, err := q.Query(ctx, `SELECT id, key_label, certificate, sign_from, destroyed_at, previous_id, emergency FROM ca_state
		WHERE kind = 'component_ca' ORDER BY sign_from DESC, created_at DESC`)
	if err != nil {
		return nil, err
	}
	roots, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (caRow, error) {
		var c caRow
		return c, r.Scan(&c.id, &c.label, &c.der, &c.signFrom, &c.destroyed, &c.previous, &c.emergency)
	})
	if err != nil {
		return nil, err
	}
	for i := range roots {
		if roots[i].cert, err = x509.ParseCertificate(roots[i].der); err != nil {
			return nil, fmt.Errorf("pki: stored CA certificate: %w", err)
		}
	}
	return roots, nil
}

// classify sets the phase of every root. roots are ordered by sign_from,
// newest first; the current root is the first live one whose sign_from has
// passed.
func (s *Service) classify(roots []caRow) (phases []string, current int) {
	now := s.now()
	current = -1
	phases = make([]string, len(roots))
	for i, r := range roots {
		switch {
		case r.destroyed != nil:
			phases[i] = CAPhaseRetired
		case !now.Before(r.cert.NotAfter):
			phases[i] = CAPhaseExpired
		case now.Before(r.signFrom):
			phases[i] = CAPhasePublished
		case current < 0:
			phases[i], current = CAPhaseCurrent, i
		default:
			phases[i] = CAPhasePrevious
		}
	}
	return phases, current
}

// retireSpan is the delay from a switch to the retirement of the previous
// root: the longest leaf lifetime plus twice the clock skew.
func (c Config) retireSpan() time.Duration {
	return max(c.RayCertLifetime, c.ComponentCertLifetime, 2*c.SignerRotation) + 2*clockSkew
}

// validateCARotation checks that automatic rotations cannot overlap: a
// rotation must finish (publish window plus retirement) before the old root
// expires, and before the new root's own rotation is due.
func (c Config) validateCARotation() error {
	if c.CAPublishWindow < 0 || c.CARotateBefore < 0 {
		return errors.New("pki: CAPublishWindow and CARotateBefore must not be negative")
	}
	if c.DisableCAAutoRotate {
		return nil
	}
	cycle := c.CAPublishWindow + c.retireSpan()
	if c.CARotateBefore <= cycle {
		return fmt.Errorf("pki: CARotateBefore %s must exceed the publish window plus the retirement delay (%s)", c.CARotateBefore, cycle)
	}
	if c.CARotateBefore+cycle >= c.CALifetime {
		return fmt.Errorf("pki: CARotateBefore %s plus a rotation cycle of %s must stay below CALifetime %s", c.CARotateBefore, cycle, c.CALifetime)
	}
	return nil
}

// retireAfter is when a previous root's last leaf has expired: the switch to
// the next root plus the longest leaf lifetime and the clock skew.
func (s *Service) retireAfter(next caRow) time.Time {
	return next.signFrom.Add(s.cfg.retireSpan())
}

// validLeaves counts the recorded unexpired, unrevoked certificates issued
// by root: component and ray certificates and signer certificates.
func (s *Service) validLeaves(ctx context.Context, root *x509.Certificate) (int, error) {
	rows, err := s.db.Query(ctx, `SELECT certificate FROM ca_issued_certificates WHERE not_after > $1 AND revoked_at IS NULL
		UNION ALL SELECT certificate FROM ca_state WHERE kind = 'signer' AND destroyed_at IS NULL AND not_after > $1`, s.now())
	if err != nil {
		return 0, err
	}
	ders, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return 0, err
	}
	n := 0
	for _, d := range ders {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return 0, fmt.Errorf("pki: stored certificate: %w", err)
		}
		if c.CheckSignatureFrom(root) == nil {
			n++
		}
	}
	return n, nil
}

// ComponentCAs lists every component CA root, newest first, with its phase.
func (s *Service) ComponentCAs(ctx context.Context) ([]ComponentCA, error) {
	roots, err := s.loadRoots(ctx, s.db)
	if err != nil {
		return nil, err
	}
	phases, current := s.classify(roots)
	out := make([]ComponentCA, 0, len(roots))
	for i, r := range roots {
		ca := ComponentCA{ID: r.id, KeyLabel: r.label, Fingerprint: rootFingerprint(r.der), Subject: r.cert.Subject.String(),
			CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.der})),
			NotBefore:      r.cert.NotBefore, NotAfter: r.cert.NotAfter, SignFrom: r.signFrom, Phase: phases[i], RetiredAt: r.destroyed}
		if phases[i] == CAPhasePrevious && current >= 0 {
			t := s.retireAfter(roots[current])
			ca.RetireAfter = &t
			if ca.ValidLeaves, err = s.validLeaves(ctx, r.cert); err != nil {
				return nil, err
			}
		}
		out = append(out, ca)
	}
	return out, nil
}

func errCARotation(kind problem.Kind, code, detail string) error {
	return &problem.Error{Kind: kind, Type: "precondition-failed", Code: code, Detail: detail}
}

// CAOperatorAction identifies the operator behind a manual root rotation
// step, for the audit entry. WS1's CLI fills it from its own authentication
// of the operator.
type CAOperatorAction struct {
	// Operator names the person (required for emergency rotations and
	// retirements).
	Operator string
	// Reason is recorded in the audit entry (required for emergency
	// rotations and forced retirements).
	Reason string
}

func (a CAOperatorAction) actor() auditRef {
	if a.Operator == "" {
		return systemActor()
	}
	return auditRef{Type: "admin", ID: truncate(a.Operator, 256)}
}

// RotateCAOptions controls RotateComponentCA.
type RotateCAOptions struct {
	CAOperatorAction
	// Emergency is the compromise mode: the new root signs at once, a root
	// that is still only published is retired, and the rotation is allowed
	// while a previous root exists. Rays that hold only the old root
	// cannot verify new certificates until they re-enroll; the operator then
	// retires the compromised root with a forced retirement.
	Emergency bool
	automatic bool
}

// RotateComponentCA starts a component CA root rotation and returns the new
// root. A planned rotation is refused while a published root has not
// started signing yet or a previous root has not retired.
func (s *Service) RotateComponentCA(ctx context.Context, opts RotateCAOptions) (ComponentCA, error) {
	if opts.Emergency && (opts.Operator == "" || opts.Reason == "") {
		return ComponentCA{}, errBadRequest("operator_required", "An emergency rotation needs the operator and a reason.")
	}
	now := s.now().UTC().Truncate(time.Second)
	signFrom := now.Add(s.cfg.CAPublishWindow)
	if opts.Emergency {
		signFrom = now
	}
	var (
		created    *createdKey
		superseded []caRow
	)
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCA); err != nil {
			return err
		}
		roots, err := s.loadRoots(ctx, tx)
		if err != nil {
			return err
		}
		phases, current := s.classify(roots)
		var previous *uuid.UUID
		if current >= 0 {
			previous = &roots[current].id
		}
		for i, p := range phases {
			switch {
			case p == CAPhasePublished && opts.Emergency:
				// It would take over from the emergency root at its
				// sign_from; it never signed, so it is retired now.
				superseded = append(superseded, roots[i])
			case p == CAPhasePublished:
				return errCARotation(problem.KindConflict, "component_ca_rotation_in_progress",
					fmt.Sprintf("Root %s is published and signs from %s.", rootFingerprint(roots[i].der), roots[i].signFrom.Format(time.RFC3339)))
			case p == CAPhasePrevious && !opts.Emergency:
				return errCARotation(problem.KindConflict, "component_ca_retire_pending",
					fmt.Sprintf("Previous root %s has not retired yet.", rootFingerprint(roots[i].der)))
			}
		}
		for _, r := range superseded {
			if _, err := tx.Exec(ctx, `UPDATE ca_state SET destroyed_at = $2 WHERE id = $1 AND destroyed_at IS NULL`, r.id, s.now()); err != nil {
				return err
			}
		}
		created, err = s.createCA(ctx, tx, signFrom, true, previous, opts.Emergency)
		return err
	})
	if err != nil {
		s.discard(ctx, created)
		return ComponentCA{}, err
	}
	trigger := "operator"
	if opts.automatic {
		trigger = "automatic"
	}
	created.event.actor = opts.actor()
	created.event.details["emergency"] = opts.Emergency
	created.event.details["trigger"] = trigger
	if opts.Reason != "" {
		created.event.details["reason"] = truncate(opts.Reason, 500)
	}
	s.auditSystem(ctx, created.event)
	for _, r := range superseded {
		if err := s.keys.Destroy(ctx, r.label); err != nil && !errors.Is(err, ErrKeyNotFound) {
			s.log.WarnContext(ctx, "destroy superseded published root key", "key_label", r.label, "error", err)
		}
		s.auditSystem(ctx, auditEvent{action: "key_rotate", outcome: "success", actor: opts.actor(),
			details: map[string]any{"key": "component_ca", "phase": "retire", "fingerprint": rootFingerprint(r.der),
				"superseded_by": created.event.details["fingerprint"], "forced": true}})
	}
	if opts.Emergency {
		s.cpCerts.reset()
	}
	s.signRootRotations(ctx)
	s.changed(ctx, "component CA rotation")
	cas, err := s.ComponentCAs(ctx)
	if err != nil {
		return ComponentCA{}, err
	}
	for _, c := range cas {
		if c.KeyLabel == created.label {
			return c, nil
		}
	}
	return ComponentCA{}, errors.New("pki: rotated root not found")
}

// MaintainComponentCA runs the automatic steps of root rotation: it retires
// previous roots after RetireAfter once their recorded leaves have expired,
// and, unless DisableCAAutoRotate is set, starts a rotation when the current
// root expires within CARotateBefore. The signer job calls it on every
// replica.
func (s *Service) MaintainComponentCA(ctx context.Context) error {
	roots, err := s.loadRoots(ctx, s.db)
	if err != nil {
		return err
	}
	phases, current := s.classify(roots)
	var errs []error
	for i, p := range phases {
		if p != CAPhasePrevious || current < 0 || s.now().Before(s.retireAfter(roots[current])) {
			continue
		}
		// A root with valid leaves is logged by retireRoot and retried on
		// the next run.
		if err := s.retireRoot(ctx, roots[i], retireMode{}); err != nil && problemCodeOf(err) != "component_ca_leaves_valid" {
			errs = append(errs, err)
		}
	}
	if !s.cfg.DisableCAAutoRotate && current >= 0 && !slices.Contains(phases, CAPhasePublished) && !slices.Contains(phases, CAPhasePrevious) &&
		!s.now().Before(roots[current].cert.NotAfter.Add(-s.cfg.CARotateBefore)) {
		// A conflict means another replica rotated at the same time.
		if _, err := s.RotateComponentCA(ctx, RotateCAOptions{automatic: true}); err != nil && !isConflict(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func isConflict(err error) bool {
	var pe *problem.Error
	return errors.As(err, &pe) && pe.Kind == problem.KindConflict
}

func problemCodeOf(err error) string {
	var pe *problem.Error
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// RetireCAOptions controls RetireComponentCA.
type RetireCAOptions struct {
	CAOperatorAction
	// Force retires before RetireAfter and while certificates the root
	// issued are still valid: the step after an emergency rotation. It
	// requires ConfirmFingerprint, Operator and Reason.
	Force bool
	// ConfirmFingerprint must equal the root's fingerprint for a forced
	// retirement, so a mistyped ID cannot cut off every ray.
	ConfirmFingerprint string
}

type retireMode struct {
	force bool
	by    CAOperatorAction
}

// RetireComponentCA retires a previous root on the operator's request.
// Without Force it applies the automatic rules (RetireAfter passed, no valid
// recorded leaf) and only saves waiting for the next job run. The current
// root and published roots cannot be retired.
func (s *Service) RetireComponentCA(ctx context.Context, id uuid.UUID, opts RetireCAOptions) error {
	if opts.Operator == "" {
		return errBadRequest("operator_required", "Retiring a root needs the operator.")
	}
	roots, err := s.loadRoots(ctx, s.db)
	if err != nil {
		return err
	}
	phases, current := s.classify(roots)
	for i, r := range roots {
		if r.id != id {
			continue
		}
		switch phases[i] {
		case CAPhaseRetired:
			return nil
		case CAPhaseCurrent, CAPhasePublished:
			return errCARotation(problem.KindPreconditionFailed, "component_ca_in_use", "The current or a published root cannot be retired.")
		}
		if opts.Force {
			if opts.Reason == "" || !strings.EqualFold(opts.ConfirmFingerprint, rootFingerprint(r.der)) {
				return errBadRequest("confirmation_required", "A forced retirement needs a reason and the root's fingerprint as confirmation.")
			}
		} else if current >= 0 && s.now().Before(s.retireAfter(roots[current])) {
			return errCARotation(problem.KindPreconditionFailed, "component_ca_retire_too_early",
				fmt.Sprintf("Certificates of root %s may be valid until %s; retire after that or force after an emergency rotation.",
					rootFingerprint(r.der), s.retireAfter(roots[current]).Format(time.RFC3339)))
		}
		return s.retireRoot(ctx, r, retireMode{force: opts.Force, by: opts.CAOperatorAction})
	}
	return &problem.Error{Kind: problem.KindNotFound, Type: "not-found", Code: "component_ca_not_found"}
}

// retireRoot removes root from the trust bundle and destroys its token key
// under the CA lock, so concurrent replicas retire and audit it once. Unless
// forced it is refused while a recorded certificate it issued is unexpired
// and unrevoked.
func (s *Service) retireRoot(ctx context.Context, root caRow, mode retireMode) error {
	fp := rootFingerprint(root.der)
	n, err := s.validLeaves(ctx, root.cert)
	if err != nil {
		return err
	}
	if n > 0 && !mode.force {
		s.log.WarnContext(ctx, "previous component CA still has valid certificates; renew or re-enroll them before it retires",
			"fingerprint", fp, "valid_certificates", n)
		return errCARotation(problem.KindPreconditionFailed, "component_ca_leaves_valid",
			fmt.Sprintf("%d unexpired certificates issued by root %s are still recorded.", n, fp))
	}
	retired := false
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCA); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE ca_state SET destroyed_at = $2 WHERE id = $1 AND destroyed_at IS NULL`, root.id, s.now())
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		retired = true
		// The key is destroyed before the commit: a failed commit leaves a
		// keyless root in the bundle until the next run, never a retired
		// root with a live key.
		if err := s.keys.Destroy(ctx, root.label); err != nil && !errors.Is(err, ErrKeyNotFound) {
			return fmt.Errorf("pki: destroy component CA key %q: %w", root.label, err)
		}
		return nil
	})
	if err != nil || !retired {
		return err
	}
	s.cpCerts.reset()
	details := map[string]any{"key": "component_ca", "phase": "retire", "fingerprint": fp, "forced": mode.force, "valid_certificates": n}
	if mode.by.Reason != "" {
		details["reason"] = truncate(mode.by.Reason, 500)
	}
	s.auditSystem(ctx, auditEvent{action: "key_rotate", outcome: "success", actor: mode.by.actor(), details: details})
	s.signRootRotations(ctx)
	s.changed(ctx, "component CA retired")
	return nil
}

// ControlPlaneJoinCertificates returns this replica's certificates for the
// data plane join connection: one per live component CA root (current,
// published, then previous), each with every live root appended to the
// chain. A joining data plane pins one root by fingerprint
// (dataplane.edge.joinCAFingerprint, ADR-0003 decision 3) and accepts only a
// leaf that chains to it. During a rotation either pin is valid, so the edge
// link dialer (WS1) offers these certificates in turn until the replica
// accepts one (ADR-0047). A join leaf is presented only to a replica that
// pinned its root, so a published root may issue it before its sign_from;
// a previous root's leaf ends at its RetireAfter.
func (s *Service) ControlPlaneJoinCertificates(ctx context.Context, replica string) ([]*tls.Certificate, error) {
	id := mtls.ID{Role: mtls.RoleControlPlane, Name: replica}
	if err := id.Validate(); err != nil {
		return nil, err
	}
	roots, err := s.loadRoots(ctx, s.db)
	if err != nil {
		return nil, err
	}
	phases, current := s.classify(roots)
	var chain [][]byte
	var order []int
	for _, want := range []string{CAPhaseCurrent, CAPhasePublished, CAPhasePrevious} {
		for i, p := range phases {
			if p == want {
				order = append(order, i)
			}
		}
	}
	for i, p := range phases {
		if p == CAPhaseCurrent || p == CAPhasePublished || p == CAPhasePrevious {
			chain = append(chain, roots[i].der)
		}
	}
	s.joinCerts.mu.Lock()
	defer s.joinCerts.mu.Unlock()
	if s.joinCerts.certs == nil {
		s.joinCerts.certs = map[string]*tls.Certificate{}
	}
	out := make([]*tls.Certificate, 0, len(order))
	for _, i := range order {
		r := roots[i]
		key := replica + "/" + r.label
		c := s.joinCerts.certs[key]
		if c == nil || !s.now().Before(renewAfter(c.Leaf)) {
			lifetime := s.cfg.ComponentCertLifetime
			if phases[i] == CAPhasePrevious && current >= 0 {
				lifetime = min(lifetime, s.retireAfter(roots[current]).Sub(s.now()))
			}
			if lifetime <= clockSkew {
				continue
			}
			signer, err := s.keys.Signer(ctx, r.label)
			if err != nil {
				return nil, err
			}
			pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, err
			}
			leaf, err := s.issueLeaf(ctx, leafRequest{id: id, pub: &pk.PublicKey, lifetime: lifetime,
				usages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
				ca:     &authority{cert: r.cert, signer: signer, label: r.label}})
			if err != nil {
				return nil, err
			}
			c = &tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: pk, Leaf: leaf}
			s.joinCerts.certs[key] = c
		}
		withChain := *c
		withChain.Certificate = append(slices.Clip(c.Certificate), chain...)
		out = append(out, &withChain)
	}
	// Drop cached leaves of roots that are no longer live.
	for k := range s.joinCerts.certs {
		live := false
		for _, i := range order {
			live = live || k == replica+"/"+roots[i].label
		}
		if !live && strings.HasPrefix(k, replica+"/") {
			delete(s.joinCerts.certs, k)
		}
	}
	return out, nil
}
