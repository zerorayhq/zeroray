package edge

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"math/rand/v2"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
)

// Pacing of the early edge link certificate renewal after a root switch
// (FR-CRT-05, ADR-0047 amendment of 2027-01-01).
const (
	// rootSwitchJitter bounds the random delay before the early renewal,
	// drawn evenly from [0, rootSwitchJitter), so that the replicas of an
	// installation, which receive the switch in the same revision, do not
	// renew in the same second (as the ray, ADR-0095 decision 3).
	rootSwitchJitter = 5 * time.Minute
	// rootSwitchMinInterval is the shortest time between two early
	// renewals of one process, so that a trust bundle that keeps changing
	// its current root cannot make the replica renew continuously.
	rootSwitchMinInterval = 15 * time.Minute
	// rootSwitchSkew is the clock skew allowed on a PUBLISHED rotation's
	// sign_from, the same minute the control plane's CA allows for (WS11
	// clockSkew): a root counts as signing only from sign_from plus this
	// margin, so a data plane clock that runs ahead does not spend the one
	// early renewal per root before the control plane issues from it.
	rootSwitchSkew = time.Minute
)

// signingRoot is what the data plane derives from a trust bundle about the
// component CA root that signs new certificates.
type signingRoot struct {
	// cert is the current signing root, nil when the bundle names none.
	cert *x509.Certificate
	// sum is the SHA-256 of cert's DER.
	sum [32]byte
	// nextSignFrom is the earliest time after now at which a root that is
	// published but not signing yet starts to count as signing (its
	// sign_from plus rootSwitchSkew), zero when there is none. The current
	// root can change then without a new revision.
	nextSignFrom time.Time
}

// rootInfo is what the listed root rotations say about one bundle root.
type rootInfo struct {
	cert    *x509.Certificate
	sum     [32]byte
	known   bool      // a rotation names it as its new root
	signing bool      // that rotation is SWITCHED or RETIRED, or PUBLISHED with sign_from plus skew passed
	pending time.Time // sign_from plus skew of a PUBLISHED rotation still in the future
}

// currentSigningRoot derives the current signing root from a trust bundle
// the way WS11 publishes it (ADR-0047 decision 1, ADR-0094). The bundle
// itself does not mark the current root: component_ca_certificates holds
// every live root (published, current and previous), ordered by sign_from
// descending. The signed root rotations for rays in the same bundle carry
// each rotation's new root, the root it replaces, its phase and sign_from.
// The data plane reads them for this local decision only; it relays them
// unchanged and does not verify their signatures, because the whole bundle
// comes from the control plane over the mutually authenticated edge link.
//
// The rules, for the roots in the bundle:
//
//   - A root whose rotations are all PUBLISHED with sign_from plus
//     rootSwitchSkew in the future is pending: not signing yet.
//   - A root that a signing rotation (SWITCHED, RETIRED, or PUBLISHED with
//     sign_from plus rootSwitchSkew passed) replaced, as its
//     previous_root_sha256, is superseded: it no longer signs.
//   - The first root in bundle order that is neither pending nor superseded
//     is current. WS11 orders the bundle by sign_from, latest first, so this
//     is the root its currentCA signs with, also when a message is missing.
//     Outside a rotation the bundle holds one root, and that root is current.
func currentSigningRoot(tb *edgev1.TrustBundle, now time.Time) signingRoot {
	roots := make([]*rootInfo, 0, len(tb.GetComponentCaCertificates()))
	bySum := map[[32]byte]*rootInfo{}
	for _, der := range tb.GetComponentCaCertificates() {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		ri := &rootInfo{cert: c, sum: sha256.Sum256(der)}
		if bySum[ri.sum] != nil {
			continue
		}
		bySum[ri.sum] = ri
		roots = append(roots, ri)
	}
	type replaced struct {
		prev []byte
		by   *rootInfo
		now  bool // the rotation signs already
	}
	var repl []replaced
	for _, m := range tb.GetRayRootRotations() {
		if m.GetPayloadType() != raytrust.RootRotationType {
			continue
		}
		rr := &tunnelv1.RootRotation{}
		if proto.Unmarshal(m.GetPayload(), rr) != nil {
			continue
		}
		ri := bySum[sha256.Sum256(rr.GetRootCertificate())]
		if ri == nil {
			continue // a withdrawn or retired new root is no longer live
		}
		var signs bool
		switch rr.GetPhase() {
		case tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED:
			// The phase says it signs, whatever the clocks say.
			signs = true
		case tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED:
			if rr.GetSignFrom() == nil {
				continue
			}
			from := rr.GetSignFrom().AsTime().Add(rootSwitchSkew)
			signs = !now.Before(from)
			if !signs && (ri.pending.IsZero() || from.Before(ri.pending)) {
				ri.pending = from
			}
		default:
			continue // WITHDRAWN and unknown phases say nothing about signing
		}
		ri.known = true
		ri.signing = ri.signing || signs
		repl = append(repl, replaced{prev: rr.GetPreviousRootSha256(), by: ri, now: signs})
	}
	superseded := map[[32]byte]bool{}
	for _, r := range repl {
		if r.now && len(r.prev) == sha256.Size && !bytes.Equal(r.prev, r.by.sum[:]) {
			superseded[[32]byte(r.prev)] = true
		}
	}
	var out signingRoot
	for _, ri := range roots {
		if ri.known && !ri.signing {
			if out.nextSignFrom.IsZero() || ri.pending.Before(out.nextSignFrom) {
				out.nextSignFrom = ri.pending
			}
			continue
		}
		if superseded[ri.sum] || out.cert != nil {
			continue
		}
		out.cert, out.sum = ri.cert, ri.sum
	}
	return out
}

// chainsTo reports whether leaf was issued by root.
func chainsTo(leaf, root *x509.Certificate) bool {
	if leaf == nil || root == nil {
		return false
	}
	if len(leaf.AuthorityKeyId) > 0 && len(root.SubjectKeyId) > 0 && !bytes.Equal(leaf.AuthorityKeyId, root.SubjectKeyId) {
		return false
	}
	return bytes.Equal(leaf.RawIssuer, root.RawSubject) && leaf.CheckSignatureFrom(root) == nil
}

// rootSwitch schedules the early renewal of the edge link certificate once
// its root is no longer the current signing root (FR-CRT-05). It keeps its
// state in memory: a restarted replica evaluates the next configuration
// snapshot again, which costs at most one renewal.
type rootSwitch struct {
	mu     sync.Mutex
	bundle *edgev1.TrustBundle
	wake   chan struct{}

	// pending is set while an early renewal towards target is scheduled
	// at due.
	pending bool
	target  [32]byte
	due     time.Time
	// handled is the current root of the last early renewal that
	// succeeded; the replica does not renew early for it again.
	handled    [32]byte
	hasHandled bool
	// lastEarly is when the last early renewal succeeded.
	lastEarly time.Time

	// Test hooks; zero values mean the constants above.
	jitter      func(time.Duration) time.Duration
	minInterval time.Duration
}

func (r *rootSwitch) wakeCh() chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.wake == nil {
		r.wake = make(chan struct{}, 1)
	}
	return r.wake
}

// setBundle records the trust bundle of a newly applied configuration
// revision and wakes the renewal loop. It never blocks: it runs inside the
// configuration store's listener.
func (r *rootSwitch) setBundle(tb *edgev1.TrustBundle) {
	ch := r.wakeCh()
	r.mu.Lock()
	r.bundle = tb
	r.mu.Unlock()
	select {
	case ch <- struct{}{}:
	default:
	}
}

// plan returns when an early renewal is due, zero when none is, and when
// the plan must be evaluated again without a new revision (zero for
// never). Evaluating the same bundle again changes nothing: a scheduled
// renewal keeps its due time, and a root that an early renewal was already
// done for does not start another.
func (r *rootSwitch) plan(leaf *x509.Certificate, now time.Time) (due, reeval time.Time) {
	r.mu.Lock()
	bundle := r.bundle
	r.mu.Unlock()
	if bundle == nil || leaf == nil {
		return time.Time{}, time.Time{}
	}
	// Parsing and checking signatures stays outside the lock, so that
	// setBundle, called by the configuration store, never waits for it.
	cur := currentSigningRoot(bundle, now)
	reeval = cur.nextSignFrom
	var onCurrent bool
	if cur.cert != nil {
		onCurrent = chainsTo(leaf, cur.cert)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur.cert == nil || onCurrent || (r.hasHandled && r.handled == cur.sum) {
		r.pending = false
		return time.Time{}, reeval
	}
	if r.pending {
		// A further switch while one is scheduled moves the target but
		// keeps the due time, so it cannot postpone the renewal.
		r.target = cur.sum
		return r.due, reeval
	}
	jitter, minInterval := r.jitter, r.minInterval
	if jitter == nil {
		jitter = func(d time.Duration) time.Duration { return rand.N(d) } // #nosec G404 -- jitter, not security relevant.
	}
	if minInterval == 0 {
		minInterval = rootSwitchMinInterval
	}
	r.pending, r.target = true, cur.sum
	r.due = now.Add(jitter(rootSwitchJitter))
	if !r.lastEarly.IsZero() && r.due.Before(r.lastEarly.Add(minInterval)) {
		r.due = r.lastEarly.Add(minInterval)
	}
	return r.due, reeval
}

// renewed records a successful renewal. It reports whether an early
// renewal was scheduled, and whether the new certificate still does not
// chain to its target root (the control plane issued from another root).
// A successful renewal ends the schedule in either case, so the replica
// cannot loop on a root the control plane does not issue from.
func (r *rootSwitch) renewed(leaf *x509.Certificate, early bool, now time.Time) (wasPending, offTarget bool) {
	r.mu.Lock()
	if !r.pending {
		r.mu.Unlock()
		return false, false
	}
	r.pending = false
	r.handled, r.hasHandled = r.target, true
	if early {
		r.lastEarly = now
	}
	bundle, target := r.bundle, r.target
	r.mu.Unlock()
	if bundle != nil {
		for _, der := range bundle.GetComponentCaCertificates() {
			if sha256.Sum256(der) != target {
				continue
			}
			if root, err := x509.ParseCertificate(der); err == nil {
				return true, !chainsTo(leaf, root)
			}
		}
	}
	return true, false
}
