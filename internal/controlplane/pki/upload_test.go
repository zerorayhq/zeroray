package pki

import (
	"bytes"
	"errors"
	"testing"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// problemCode returns the machine-readable code of a problem error.
func problemCode(err error) string {
	var pe *problem.Error
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func ptr[T any](v T) *T { return &v }

// TestUploadCertificate covers FR-CRT-01 (upload source) and the WS11
// acceptance criterion "an uploaded chain with a mismatched key is
// rejected", plus NFR-SEC-04 (the key is stored sealed).
func TestUploadCertificate(t *testing.T) {
	e := newEnv(t)
	h := e.s.AdminHandlers()
	host := "portal.access.example.com"
	crt, key := testServerCert(t, host, e.clock.Now().Add(60*24*time.Hour))
	_, otherKey := testServerCert(t, host, e.clock.Now().Add(60*24*time.Hour))

	create := func(hosts []string, c, k []byte) (adminapi.CreateCertificateResponseObject, error) {
		return h.CreateCertificate(e.ctx, adminapi.CreateCertificateRequestObject{Body: &adminapi.CertificateCreate{
			Name: "uploaded", Source: SourceUpload, Hostnames: hosts, CertificatePem: ptr(string(c)), PrivateKeyPem: ptr(string(k))}})
	}
	if _, err := create([]string{host}, crt, otherKey); problemCode(err) != "key_mismatch" {
		t.Fatalf("mismatched key: %v, want key_mismatch", err)
	}
	if _, err := create([]string{"other.access.example.com"}, crt, key); problemCode(err) != "hostname_not_covered" {
		t.Fatalf("uncovered host: %v", err)
	}
	expired, expiredKey := testServerCert(t, host, e.clock.Now().Add(-time.Hour))
	if _, err := create([]string{host}, expired, expiredKey); problemCode(err) != "certificate_expired" {
		t.Fatalf("expired certificate: %v", err)
	}
	if _, err := create([]string{host}, []byte("junk"), key); problemCode(err) != "invalid_pem" {
		t.Fatalf("junk PEM: %v", err)
	}
	if _, err := h.CreateCertificate(e.ctx, adminapi.CreateCertificateRequestObject{Body: &adminapi.CertificateCreate{
		Name: "x", Source: SourceUpload, Hostnames: []string{host}}}); problemCode(err) != "upload_required" {
		t.Fatalf("missing PEM: %v", err)
	}
	if n := len(e.audit.find("certificate_issue", "success")); n != 0 {
		t.Fatalf("rejected uploads audited as issued: %d", n)
	}

	before := e.notify.count()
	resp, err := create([]string{host}, crt, key)
	if err != nil {
		t.Fatal(err)
	}
	created := resp.(adminapi.CreateCertificate201JSONResponse).Body
	if created.Source != SourceUpload || *created.Status != "valid" || created.NotAfter == nil {
		t.Fatalf("created %+v", created)
	}
	if e.notify.count() == before || len(e.audit.find("certificate_issue", "success")) != 1 {
		t.Fatal("upload did not publish a revision or audit the issue")
	}
	snap, err := e.s.ServerCertificates(e.ctx)
	if err != nil || len(snap) != 1 {
		t.Fatalf("snapshot %v %v", snap, err)
	}
	tlsPairFromSnapshot(t, snap[0].GetCertificateChain(), snap[0].GetPrivateKey())
	var sealed []byte
	if err := e.db.QueryRow(e.ctx, `SELECT private_key_sealed FROM certificates`).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, snap[0].GetPrivateKey()) {
		t.Fatal("private key stored in plain text")
	}

	// Renewal is not available for uploads (IF-1: 409).
	if _, err := h.RenewCertificate(e.ctx, adminapi.RenewCertificateRequestObject{Id: *created.Id}); problemCode(err) != "not_renewable" {
		t.Fatalf("renew upload: %v", err)
	}

	// PATCH: a new host name the chain does not cover is refused.
	upd := func(etag string, b adminapi.CertificateUpdate) (adminapi.UpdateCertificateResponseObject, error) {
		return h.UpdateCertificate(e.ctx, adminapi.UpdateCertificateRequestObject{Id: *created.Id, Params: adminapi.UpdateCertificateParams{IfMatch: etag}, Body: &b})
	}
	if _, err := upd(*created.Etag, adminapi.CertificateUpdate{Hostnames: &[]string{"crm.access.example.com"}}); problemCode(err) != "hostname_not_covered" {
		t.Fatalf("uncovered host on update: %v", err)
	}
	acme := adminapi.CertificateUpdate{}
	acme.Acme = &struct {
		AccountEmail *openapi_types.Email                     `json:"account_email,omitempty"`
		Challenge    *adminapi.CertificateUpdateAcmeChallenge `json:"challenge,omitempty"`
		DirectoryUrl *string                                  `json:"directory_url,omitempty"`
		DnsProvider  *string                                  `json:"dns_provider,omitempty"`
	}{}
	if r, err := upd(*created.Etag, acme); err != nil {
		t.Fatal(err)
	} else if _, ok := r.(adminapi.UpdateCertificate422ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("acme on an upload: %T, want 422", r)
	}

	// A new chain and key replace the old ones; a mismatched pair is refused.
	crt2, key2 := testServerCert(t, host, e.clock.Now().Add(80*24*time.Hour))
	if _, err := upd(*created.Etag, adminapi.CertificateUpdate{CertificatePem: ptr(string(crt2)), PrivateKeyPem: ptr(string(key))}); problemCode(err) != "key_mismatch" {
		t.Fatalf("mismatched replacement: %v", err)
	}
	ur, err := upd(*created.Etag, adminapi.CertificateUpdate{CertificatePem: ptr(string(crt2)), PrivateKeyPem: ptr(string(key2))})
	if err != nil {
		t.Fatal(err)
	}
	replaced := ur.(adminapi.UpdateCertificate200JSONResponse).Body
	if *replaced.CertificatePem == *created.CertificatePem || !replaced.NotAfter.After(*created.NotAfter) {
		t.Fatal("replacement did not store the new chain")
	}
	if _, err := upd(*created.Etag, adminapi.CertificateUpdate{CertificatePem: ptr(string(crt2)), PrivateKeyPem: ptr(string(key2))}); problemCode(err) != "etag_mismatch" {
		t.Fatalf("stale If-Match: %v", err)
	}
}
