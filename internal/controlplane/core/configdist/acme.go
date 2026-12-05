package configdist

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// CapabilityAcmeChallenges is the WatchConfigRequest.capabilities token of
// a data plane that answers ConfigSnapshot.acme_challenges (ADR-0053).
const CapabilityAcmeChallenges = "acme-challenges/1"

// Defaults of AcmeChallenges (ADR-0076).
const (
	// AcmeAckTimeout bounds the wait for every connected data plane
	// replica to report the revision with a published challenge.
	AcmeAckTimeout = 60 * time.Second
	// acmeAckPoll is how often the publisher reads the reported revisions.
	acmeAckPoll = 500 * time.Millisecond
	// MaxAcmeChallenges bounds the pending challenges in the configuration;
	// a publish beyond it fails. Each is a host of one order in flight.
	MaxAcmeChallenges = 500
)

// ErrChallengesUnavailable reports that a challenge cannot be published
// now: no data plane replica is connected, or a connected one does not
// advertise CapabilityAcmeChallenges (ADR-0053 decision 5).
var ErrChallengesUnavailable = errors.New("configdist: acme challenges are not available")

// AcmeChallenges publishes ACME challenges to every data plane replica and
// withdraws them (ADR-0053 decision 7, ADR-0076). WS11's
// pki.ChallengePublisher is an adapter over it.
type AcmeChallenges struct {
	Store *store.Store
	// Timeout overrides AcmeAckTimeout; Poll overrides the poll interval
	// (tests).
	Timeout time.Duration
	Poll    time.Duration
	// Freshness overrides StreamFreshness: how recently a stream must have
	// been reported to count as connected.
	Freshness time.Duration
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

func (a *AcmeChallenges) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *AcmeChallenges) freshness() time.Duration {
	if a.Freshness > 0 {
		return a.Freshness
	}
	return StreamFreshness
}

// Publish adds the challenge c, publishes a configuration revision and
// returns once every connected data plane replica that advertises
// CapabilityAcmeChallenges reports that revision or a later one. It fails
// with ErrChallengesUnavailable when no replica is connected or one of
// them lacks the capability, and with a timeout error when the replicas do
// not report the revision in time; the challenge is then withdrawn again.
func (a *AcmeChallenges) Publish(ctx context.Context, c *edgev1.AcmeChallenge) error {
	if err := validChallenge(c); err != nil {
		return err
	}
	host := strings.ToLower(c.GetHost())
	var rev uint64
	err := a.Store.Tx(ctx, func(tx pgx.Tx) error {
		// Under the revision lock, so two publishes cannot both pass the
		// limit and the gate reads what earlier revisions committed.
		if err := store.LockRevisions(ctx, tx); err != nil {
			return err
		}
		streams, err := store.ConnectedConfigStreams(ctx, tx, a.freshness())
		if err != nil {
			return err
		}
		if len(streams) == 0 {
			return fmt.Errorf("%w: no data plane replica is connected", ErrChallengesUnavailable)
		}
		if old := withoutCapability(streams); len(old) > 0 {
			return fmt.Errorf("%w: %s", ErrChallengesUnavailable, missingCapability(old))
		}
		now := a.now()
		active, err := store.ActiveAcmeChallenges(ctx, tx, now)
		if err != nil {
			return err
		}
		if len(active) >= MaxAcmeChallenges && !slices.ContainsFunc(active, func(x store.AcmeChallenge) bool {
			return x.Host == host && x.Token == c.GetToken()
		}) {
			return fmt.Errorf("configdist: %d acme challenges are pending already", len(active))
		}
		if err := store.PutAcmeChallenge(ctx, tx, store.AcmeChallenge{
			Host: host, Token: c.GetToken(), Type: int16(edgev1.AcmeChallengeType_ACME_CHALLENGE_TYPE_TLS_ALPN_01), KeyAuthorization: c.GetKeyAuthorization(),
			ExpiresAt: c.GetExpiresAt().AsTime(),
		}, now); err != nil {
			return err
		}
		rev, err = store.BumpRevision(ctx, tx, "acme challenge published")
		return err
	})
	if err != nil {
		return err
	}
	if err := a.waitForRevision(ctx, rev); err != nil {
		// The ACME server is not told that the challenge is ready, so it
		// is of no use; the next order publishes a new one.
		wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if werr := a.Withdraw(wctx, host, c.GetToken()); werr != nil {
			return errors.Join(err, werr)
		}
		return err
	}
	return nil
}

// NotReady returns why a challenge cannot be published now because a
// connected data plane replica does not advertise
// CapabilityAcmeChallenges, or "" (pki.ChallengeReadiness, the create-time
// check of IF-1 createCertificate). No connected replica is not a reason:
// the order retries until one connects.
func (a *AcmeChallenges) NotReady(ctx context.Context) (string, error) {
	streams, err := store.ConnectedConfigStreams(ctx, a.Store.Pool, a.freshness())
	if err != nil {
		return "", err
	}
	if old := withoutCapability(streams); len(old) > 0 {
		return missingCapability(old), nil
	}
	return "", nil
}

func withoutCapability(streams []store.ConfigStream) []string {
	var old []string
	for _, s := range streams {
		if !slices.Contains(s.Capabilities, CapabilityAcmeChallenges) {
			old = append(old, s.DataPlaneReplica)
		}
	}
	return old
}

func missingCapability(replicas []string) string {
	return fmt.Sprintf("data plane replicas %s do not answer them (capability %s)", strings.Join(replicas, ", "), CapabilityAcmeChallenges)
}

// Withdraw removes the challenge keyed by host and token and publishes a
// revision when it existed. It does not wait for the data planes: a
// replica that still answers it until the next revision does no harm, and
// expires_at bounds it anyway.
func (a *AcmeChallenges) Withdraw(ctx context.Context, host, token string) error {
	return a.Store.Tx(ctx, func(tx pgx.Tx) error {
		found, err := store.DeleteAcmeChallenge(ctx, tx, strings.ToLower(host), token)
		if err != nil || !found {
			return err
		}
		_, err = store.BumpRevision(ctx, tx, "acme challenge withdrawn")
		return err
	})
}

// waitForRevision polls until every connected data plane replica with the
// capability reports rev or later in its tunnel report.
func (a *AcmeChallenges) waitForRevision(ctx context.Context, rev uint64) error {
	timeout := a.Timeout
	if timeout <= 0 {
		timeout = AcmeAckTimeout
	}
	poll := a.Poll
	if poll <= 0 {
		poll = acmeAckPoll
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	t := time.NewTicker(poll)
	defer t.Stop()
	var (
		lagging []string // from the last successful read
		readErr error
	)
	for {
		l, err := a.lagging(ctx, rev)
		if err == nil {
			if len(l) == 0 {
				return nil
			}
			lagging, readErr = l, nil
		} else if lagging == nil {
			readErr = err
		}
		select {
		case <-ctx.Done():
			if readErr != nil {
				return fmt.Errorf("configdist: acme challenge at revision %d: %w", rev, readErr)
			}
			return fmt.Errorf("configdist: data plane replicas %s did not report revision %d within %s",
				strings.Join(lagging, ", "), rev, timeout)
		case <-t.C:
		}
	}
}

// lagging returns the connected replicas with the capability whose latest
// tunnel report names a revision below rev, or that have not reported.
func (a *AcmeChallenges) lagging(ctx context.Context, rev uint64) ([]string, error) {
	streams, err := store.ConnectedConfigStreams(ctx, a.Store.Pool, a.freshness())
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(streams))
	for _, s := range streams {
		names = append(names, s.DataPlaneReplica)
	}
	reported, err := store.ReportedRevisions(ctx, a.Store.Pool, names)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range streams {
		// A replica without the capability that connected after the
		// publish is treated like a degraded one (ADR-0053 decision 5).
		if slices.Contains(s.Capabilities, CapabilityAcmeChallenges) && reported[s.DataPlaneReplica] < rev {
			out = append(out, s.DataPlaneReplica)
		}
	}
	return out, nil
}

// validChallenge checks what the configuration may carry: a TLS-ALPN-01
// challenge for a lower-case DNS name that is not a wildcard, with a token,
// a key authorization and an expiry.
func validChallenge(c *edgev1.AcmeChallenge) error {
	h := c.GetHost()
	switch {
	case c.GetType() != edgev1.AcmeChallengeType_ACME_CHALLENGE_TYPE_TLS_ALPN_01:
		return fmt.Errorf("configdist: acme challenge type %s is not distributed", c.GetType())
	case h == "" || len(h) > 253 || strings.ContainsAny(h, "*/ ") || strings.HasSuffix(h, "."):
		return fmt.Errorf("configdist: invalid acme challenge host %q", h)
	case c.GetToken() == "" || len(c.GetToken()) > 256:
		return errors.New("configdist: invalid acme challenge token")
	case c.GetKeyAuthorization() == "" || len(c.GetKeyAuthorization()) > 512 || !strings.HasPrefix(c.GetKeyAuthorization(), c.GetToken()+"."):
		return errors.New("configdist: invalid acme key authorization")
	case c.GetExpiresAt() == nil:
		return errors.New("configdist: acme challenge without expires_at")
	}
	return nil
}

// acmeChallengeKey is the key of a challenge in Diff.
func acmeChallengeKey(c *edgev1.AcmeChallenge) string { return c.GetHost() + "/" + c.GetToken() }

// isAcmeChange reports whether ch is an ACME challenge change, which only
// data planes with CapabilityAcmeChallenges receive.
func isAcmeChange(ch *edgev1.ConfigChange) bool {
	switch ch.GetChange().(type) {
	case *edgev1.ConfigChange_UpsertAcmeChallenge, *edgev1.ConfigChange_DeleteAcmeChallenge:
		return true
	}
	return false
}
