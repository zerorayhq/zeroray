package pki

import "github.com/zerorayhq/zeroray/internal/platform/problem"

// The errors below carry the problem types and codes of IF-4
// (api/openapi/enroll.yaml) and map to the gRPC codes EnrollmentService
// documents. Details never echo secret input.

// errInvalidToken is the one answer for an unknown, expired, used or
// wrong-kind token, so a caller learns nothing about which tokens exist.
func errInvalidToken() error {
	return &problem.Error{Kind: problem.KindUnauthenticated, Type: "invalid-token", Code: "invalid_token"}
}

func errBadCSR(detail string) error {
	return &problem.Error{Kind: problem.KindInvalidArgument, Type: "bad-request", Code: "invalid_csr", Detail: detail}
}

func errUnsupportedKey() error {
	return &problem.Error{Kind: problem.KindInvalidArgument, Type: "validation-failed", Code: "unsupported_key", Detail: "The CSR key must be ECDSA P-256."}
}

func errBadCredentialKey(detail string) error {
	return &problem.Error{Kind: problem.KindInvalidArgument, Type: "bad-request", Code: "invalid_credential_key", Detail: detail}
}

func errBadRequest(code, detail string) error {
	return &problem.Error{Kind: problem.KindInvalidArgument, Type: "bad-request", Code: code, Detail: detail}
}

func errBadProof() error {
	return &problem.Error{Kind: problem.KindUnauthenticated, Type: "certificate-required", Code: "invalid_credential_key_proof", Detail: "credential_key_proof does not verify."}
}

func errCertificateRequired(detail string) error {
	return &problem.Error{Kind: problem.KindUnauthenticated, Type: "certificate-required", Code: "certificate_required", Detail: detail}
}

func errRevoked() error {
	return &problem.Error{Kind: problem.KindPermissionDenied, Type: "revoked", Code: "ray_revoked"}
}

func errNotNewest() error {
	return &problem.Error{Kind: problem.KindPermissionDenied, Type: "revoked", Code: "certificate_superseded", Detail: "Only the newest certificate issued to this identity may renew."}
}

func errRateLimited() error {
	return &problem.Error{Kind: problem.KindTooManyRequests, Type: "rate-limited", Code: "rate_limited"}
}

func errInvalidClientIP() error {
	return &problem.Error{Kind: problem.KindInvalidArgument, Type: "validation-failed", Code: "invalid_client_ip", Detail: "client_ip must be the IP address of the enrollment request."}
}

func errReplicaRevoked() error {
	return &problem.Error{Kind: problem.KindPermissionDenied, Type: "forbidden", Code: "replica_revoked",
		Detail: "This replica name was revoked by an administrator; delete its record before it can join again."}
}

func errReplicaExists() error {
	return &problem.Error{Kind: problem.KindConflict, Type: "conflict", Code: "replica_exists", Detail: "A replica with this name is already joined and active."}
}
