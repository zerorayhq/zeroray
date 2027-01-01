package edge

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	enrollapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/enroll"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
)

// serveTunnelHTTP serves the IF-4 relay on the tunnel hostname over
// HTTP/1.1: ray enrollment and certificate renewal are passed to
// EnrollmentService on the edge link (section 4.5 step 3, IF-4).
func (e *Edge) serveTunnelHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/enroll/v1/enroll":
		e.enrollRay(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/enroll/v1/renew":
		e.renewRay(w, r)
	default:
		writeProblem(w, r, probNotFound)
	}
}

func decodeStrict(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func decodeB64(s string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return b, err == nil
}

// enrollProblem maps an EnrollmentService error to the IF-4 problem.
func enrollProblem(err error, renew bool) problemBody {
	switch status.Code(err) {
	case codes.InvalidArgument:
		return probBadRequest("invalid_csr", "")
	case codes.Unauthenticated:
		if renew {
			return problemBody{Type: "certificate-required", Title: "Client certificate required", Status: http.StatusUnauthorized, Code: "certificate_required"}
		}
		return problemBody{Type: "invalid-token", Title: "Invalid enrollment token", Status: http.StatusUnauthorized, Code: "invalid_token"}
	case codes.PermissionDenied:
		if renew {
			return problemBody{Type: "revoked", Title: "Ray revoked", Status: http.StatusForbidden, Code: "ray_revoked"}
		}
		return problemBody{Type: "invalid-token", Title: "Invalid enrollment token", Status: http.StatusUnauthorized, Code: "invalid_token"}
	case codes.FailedPrecondition:
		return problemBody{Type: "validation-failed", Title: "Validation failed", Status: http.StatusUnprocessableEntity, Code: "unsupported_key"}
	case codes.ResourceExhausted:
		return problemBody{Type: "rate-limited", Title: "Too many requests", Status: http.StatusTooManyRequests, Code: "rate_limited"}
	default:
		return probUnavailable
	}
}

func rfc3339(t interface{ AsTime() time.Time }) time.Time { return t.AsTime().UTC() }

func (e *Edge) enrollRay(rw http.ResponseWriter, r *http.Request) {
	w := e.newEnrollAttempt(rw, r, "enroll")
	defer w.done()
	if e.enrollRateLimited(w, r) {
		return
	}
	var req enrollapi.EnrollRequest
	if err := decodeStrict(r, &req); err != nil {
		writeProblem(w, r, probBadRequest("invalid_request", "The request body is not a valid enrollment request."))
		return
	}
	pub, ok1 := decodeB64(req.CredentialPublicKey)
	proof, ok2 := decodeB64(req.CredentialKeyProof)
	if !ok1 || !ok2 || req.Token == "" || req.CsrPem == "" {
		writeProblem(w, r, probBadRequest("invalid_request", "The request body is not a valid enrollment request."))
		return
	}
	resp, err := e.enroll.Enroll(r.Context(), &edgev1.EnrollRequest{
		Token:               req.Token,
		CsrPem:              req.CsrPem,
		Hostname:            req.Hostname,
		Version:             req.Version,
		ClientIp:            clientIP(r),
		CredentialPublicKey: pub,
		CredentialKeyProof:  proof,
		RequestId:           logging.RequestID(r.Context()),
	})
	if err != nil {
		writeProblem(w, r, enrollProblem(err, false))
		return
	}
	out := map[string]any{
		"ray_id":           resp.GetRayId(),
		"ray_group_id":     resp.GetRayGroupId(),
		"certificate_pem":  resp.GetCertificatePem(),
		"ca_bundle_pem":    resp.GetCaBundlePem(),
		"tunnel_endpoints": resp.GetTunnelEndpoints(),
		"not_after":        rfc3339(resp.GetNotAfter()),
		"renew_after":      rfc3339(resp.GetRenewAfter()),
	}
	if rotations := e.relayRootRotations(resp.GetRootRotations()); len(rotations) > 0 {
		out["root_rotations"] = rotations
	}
	writeJSON(w, http.StatusCreated, out)
}

// Limits of IF-4 `EnrollResponse.root_rotations` (api/openapi/enroll.yaml):
// at most maxRelayedRootRotations entries of at most maxRootRotationLen
// characters each.
const (
	maxRelayedRootRotations = 8
	maxRootRotationLen      = 1 << 20
)

// relayRootRotations encodes the signed root rotations of an Edge API
// enrollment response for IF-4 `EnrollResponse.root_rotations`: each entry
// unchanged, as base64url without padding of the serialized SignedMessage
// (ADR-0094 decision 1.3). The data plane does not verify them; the ray
// verifies each entry against the roots it pinned and skips entries that
// fail, so an entry that cannot be serialized, or whose encoding exceeds the
// schema's maxLength, is logged and left out rather than failing an
// enrollment whose token is already consumed. The schema allows at most
// eight entries: beyond that the newest by the RootRotation's issued_at are
// kept (an entry whose payload does not parse counts as the oldest), since
// the ray applies them in ascending issued_at order and only the latest
// rotations can still move its anchors. The kept entries stay in the order
// the control plane sent them.
func (e *Edge) relayRootRotations(ms []*commonv1.SignedMessage) []string {
	type entry struct {
		enc    string
		issued time.Time
		pos    int
	}
	entries := make([]entry, 0, len(ms))
	for _, m := range ms {
		raw, err := proto.Marshal(m)
		if err != nil {
			e.logger.Warn("enrollment response: root rotation not relayable", "error", err)
			continue
		}
		enc := base64.RawURLEncoding.EncodeToString(raw)
		if len(enc) > maxRootRotationLen {
			e.logger.Warn("enrollment response: root rotation too large to relay", "bytes", len(raw))
			continue
		}
		var issued time.Time
		rr := &tunnelv1.RootRotation{}
		if proto.Unmarshal(m.GetPayload(), rr) == nil && rr.GetIssuedAt() != nil {
			issued = rr.GetIssuedAt().AsTime()
		}
		entries = append(entries, entry{enc: enc, issued: issued, pos: len(entries)})
	}
	if len(entries) > maxRelayedRootRotations {
		e.logger.Warn("enrollment response: more root rotations than IF-4 allows, relaying the newest",
			"count", len(entries), "relayed", maxRelayedRootRotations)
		sort.SliceStable(entries, func(i, j int) bool { return entries[i].issued.After(entries[j].issued) })
		entries = entries[:maxRelayedRootRotations]
		sort.Slice(entries, func(i, j int) bool { return entries[i].pos < entries[j].pos })
	}
	out := make([]string, len(entries))
	for i, en := range entries {
		out[i] = en.enc
	}
	return out
}

func (e *Edge) renewRay(rw http.ResponseWriter, r *http.Request) {
	w := e.newEnrollAttempt(rw, r, "renew")
	defer w.done()
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		writeProblem(w, r, problemBody{Type: "certificate-required", Title: "Client certificate required", Status: http.StatusUnauthorized, Code: "certificate_required"})
		return
	}
	if e.enrollRateLimited(w, r) {
		return
	}
	var req enrollapi.RenewRequest
	if err := decodeStrict(r, &req); err != nil {
		writeProblem(w, r, probBadRequest("invalid_request", "The request body is not a valid renewal request."))
		return
	}
	pub, ok1 := decodeB64(req.CredentialPublicKey)
	proof, ok2 := decodeB64(req.CredentialKeyProof)
	if !ok1 || !ok2 || req.CsrPem == "" {
		writeProblem(w, r, probBadRequest("invalid_request", "The request body is not a valid renewal request."))
		return
	}
	chain := make([][]byte, 0, len(r.TLS.PeerCertificates))
	for _, c := range r.TLS.PeerCertificates {
		chain = append(chain, c.Raw)
	}
	version := ""
	if req.Version != nil {
		version = *req.Version
	}
	resp, err := e.enroll.RenewCertificate(r.Context(), &edgev1.RenewCertificateRequest{
		CsrPem:                 req.CsrPem,
		ClientCertificateChain: chain,
		ClientIp:               clientIP(r),
		RequestId:              logging.RequestID(r.Context()),
		CredentialPublicKey:    pub,
		CredentialKeyProof:     proof,
		Version:                strings.TrimSpace(version),
	})
	if err != nil {
		writeProblem(w, r, enrollProblem(err, true))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"certificate_pem": resp.GetCertificatePem(),
		"ca_bundle_pem":   resp.GetCaBundlePem(),
		"not_after":       rfc3339(resp.GetNotAfter()),
		"renew_after":     rfc3339(resp.GetRenewAfter()),
	})
}
