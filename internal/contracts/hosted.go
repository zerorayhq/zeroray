package contracts

import (
	"context"
	"crypto/x509"
	"errors"
	"time"

	webhookapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/webhook"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// EdgeImplementations are the Edge API services (IF-2) implemented outside
// WS1. WS1 registers them on the edge link next to its own ConfigService,
// TunnelRegistryService and TelemetryService (section 6.2).
type EdgeImplementations struct {
	Auth       edgev1.AuthServiceServer       // WS2: login, sessions, logout
	Access     edgev1.AccessServiceServer     // WS3: PDP, grants, revocation stream
	Enrollment edgev1.EnrollmentServiceServer // WS11: ray enrollment and certificate renewal
	Recording  edgev1.RecordingServiceServer  // WS9: recording storage and index (IF-10)
	// AccessRequests is WS3's time-limited access request service
	// (priority L, FR-POL-09, ADR-0069). WS1 registers it when set; until
	// then its RPCs answer UNIMPLEMENTED.
	AccessRequests edgev1.AccessRequestServiceServer
}

// VerdictAPI is the IF-9 verdict endpoint (POST /api/webhook/v1/verdicts)
// implemented by WS3 and served by the control plane.
type VerdictAPI = webhookapi.StrictServerInterface

// AuditSink stores audit events (IF-8) in the hash-chained audit store.
// Implemented by WS9; WS1's TelemetryService forwards the records the data
// planes and rays report, and every control plane component appends
// its own. Append is idempotent per event ID (at-least-once delivery) and
// returns only after the events are durable.
type AuditSink interface {
	Append(ctx context.Context, records []*commonv1.AuditRecord) error
}

// ComponentStateSink receives component state for the component registry
// and issue detection (WS10). WS1 forwards the ComponentState events of
// TelemetryService and the tunnel reports of TunnelRegistryService.
type ComponentStateSink interface {
	ReportComponentState(ctx context.Context, states []*edgev1.ComponentState) error
	ReportTunnels(ctx context.Context, replicaID string, report *edgev1.ReportTunnelsRequest) error
}

// RevisionNotifier makes the control plane publish a new configuration
// revision on the WatchConfig stream (WS1). Workstreams whose data is part
// of the data plane or ray configuration call it after committing a
// change: WS3 for grant keys, WS11 for certificates and trust bundles, WS2
// for identity providers. reason is recorded in the revision log.
type RevisionNotifier interface {
	ConfigChanged(ctx context.Context, reason string) error
}

// GrantRevoker revokes access grants (WS3). WS2 calls it when a session
// ends or a user is disabled; the ray revocation endpoint calls
// RevokeRay (FR-CON-05); WS1 calls RevokeApplication when an
// application is deleted or disabled, or its ray group or target
// changes (FR-POL-01). The revocations reach data planes through
// WatchRevocations and rays through the tunnel Revoke message.
type GrantRevoker interface {
	RevokeSession(ctx context.Context, sessionID string, reason string) error
	RevokeUser(ctx context.Context, userID string, reason string) error
	RevokeRay(ctx context.Context, rayID string, reason string) error
	// RevokeApplication takes a typed reason, normally
	// REVOCATION_REASON_APPLICATION_CHANGED (it matches WS3's existing
	// method; the older methods keep their string reasons).
	RevokeApplication(ctx context.Context, applicationID string, reason edgev1.RevocationReason) error
}

// SessionTerminator ends user sessions (WS2), for example when WS3
// receives a pushed deny verdict for a user (IF-9).
type SessionTerminator interface {
	TerminateUserSessions(ctx context.Context, userID string, reason string) error
}

// IssuedGrant is what the control plane recorded when it signed an access
// grant (IF-5 claims `jti`, `app`, `cg`, `iat`, `exp`).
//
// IssuedAt is not the `iat` claim. It is a database clock reading (`SELECT
// now()`, in its own statement) that the PDP takes before it reads the
// application for the decision that issued the grant; the transaction that
// later records the grant stores that reading, not its own `now()`. WS1
// compares it with the application's pin reset, stamped by the same
// database clock, without skew allowance: a grant whose IssuedAt is after
// the reset was decided on the application as it was after that reset,
// except for a reset transaction that overlaps the decision (ADR-0050
// decision 5 and its residual risk).
type IssuedGrant struct {
	JTI           string
	ApplicationID string
	RayGroupID    string
	IssuedAt      time.Time
	ExpiresAt     time.Time
}

// GrantLookup finds an issued access grant by `jti` (WS3, which owns the
// grant records). WS1 uses it to check an SSH host key report before it
// pins a key (ADR-0050). It returns ErrGrantNotFound for an unknown `jti`.
type GrantLookup interface {
	LookupGrant(ctx context.Context, jti string) (IssuedGrant, error)
}

// ErrGrantNotFound is returned by GrantLookup for an unknown `jti`.
var ErrGrantNotFound = errors.New("contracts: grant not found")

// IssuedCertificate is a component certificate the control plane issued, as
// WS11 records it.
type IssuedCertificate struct {
	// Serial in the contract's form: lower-case hex of the big-endian bytes,
	// two digits per byte (hostkey.SerialHex).
	Serial string
	// Role and SubjectID name the holder: role `ray` with the
	// ray ID, or `dataplane` with the replica name.
	Role      string
	SubjectID string
	// Certificate is the issued leaf.
	Certificate *x509.Certificate
	// RevokedAt is set once the certificate or its subject was revoked.
	RevokedAt *time.Time
	// SupersededAt is set once a renewal replaced the certificate. A host
	// key report signed with a superseded certificate is accepted only when
	// its observed_at is before SupersededAt plus 60 seconds (ADR-0050).
	SupersededAt *time.Time
}

// IssuedCertificateLookup finds an issued component certificate by serial
// (WS11, which owns the issued certificates). It returns superseded
// certificates too, so a report signed shortly before a renewal still
// verifies; WS1 uses it to verify SSH host key reports (ADR-0050). It
// returns ErrCertificateNotFound for an unknown serial.
type IssuedCertificateLookup interface {
	LookupIssuedCertificate(ctx context.Context, serial string) (IssuedCertificate, error)
}

// ErrCertificateNotFound is returned by IssuedCertificateLookup for an
// unknown serial.
var ErrCertificateNotFound = errors.New("contracts: certificate not found")

// DataPlaneLinkCloser closes the edge links to a revoked data plane replica
// (section 8.4, IF-1 POST /dataplanes/{id}:revoke, #128). Implemented by WS1,
// which opens the edge links; WS11 calls it after committing the revocation
// and calling RevisionNotifier.ConfigChanged.
//
// CloseDataPlaneLinks closes every edge link this control plane replica holds
// to the replica named replica (its certificate's
// spiffe://zeroray/dataplane/<replica>) and returns how many it closed. It
// is idempotent and returns once the links are closed. The other control
// plane replicas do the same from the new revision: within 10 seconds of the
// revocation no control plane replica holds a link to the replica, and none
// opens a link to a peer whose certificate serial is in the trust bundle's
// revoked serials or whose replica name is revoked.
type DataPlaneLinkCloser interface {
	CloseDataPlaneLinks(ctx context.Context, replica string) (closed int, err error)
}
