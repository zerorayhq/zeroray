package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	coreadmin "github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
)

// enrollRequest builds an IF-4 enroll request with a fresh CSR key and the
// credential key proof over label, credential key and CSR digest.
func enrollRequest(t *testing.T, token string) *edgev1.EnrollRequest {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ignored"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credKey := cred.PublicKey().Bytes()
	csrSum := sha256.Sum256(csr)
	h := sha256.New()
	h.Write([]byte("zeroray/ray-credential-key/v1"))
	h.Write([]byte{0})
	h.Write(credKey)
	h.Write(csrSum[:])
	proof, err := ecdsa.SignASN1(rand.Reader, key, h.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	return &edgev1.EnrollRequest{
		Token: token, CsrPem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
		CredentialPublicKey: credKey, CredentialKeyProof: proof, Hostname: "conn-b.internal.example.com", Version: "1.2.0",
		ClientIp: "192.0.2.20", RequestId: "req-enroll",
	}
}

// TestRayEnrollmentReachesEdgeConfig covers issue #94 end to end as
// zeroray_app (FR-CON-02, FR-CON-05, FR-ADM-03): a ray enrolled
// through WS11 with a real token gets its rays row and a new
// configuration revision in the enrollment transaction, the Admin API lists
// it, the edge configuration carries it as active, and a revocation
// through the Admin API marks it revoked there.
func TestRayEnrollmentReachesEdgeConfig(t *testing.T) {
	ctx := context.Background()
	owner, app := coretest.StartAppDB(t)
	group := uuid.Must(uuid.NewV7())
	if _, err := store.InsertRayGroup(ctx, owner, store.RayGroup{ID: group.String(), Name: "prg-dc1"}); err != nil {
		t.Fatal(err)
	}
	st := store.New(app)
	sink, err := audit.New(app, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv := &coreadmin.Server{Store: st, Auth: coretest.Authenticator, BaseDomain: "access.example.com"}
	svc, err := pki.New(pki.Config{AllowSoftwareKeys: true, TunnelEndpoints: []string{"tunnel.access.example.com:443"}},
		pki.Deps{DB: app, Keys: pki.NewMemoryKeyStore(), Audit: sink, Rays: coreadmin.Reader{S: srv}, RayObserver: rayObserver{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	srv.Certificates = svc
	h, err := srv.Handler()
	if err != nil {
		t.Fatal(err)
	}
	b := &configdist.Builder{Store: st, BaseDomain: "access.example.com", Settings: srv.GetSettingsValue}
	edgeState := func(id string) edgev1.RayState {
		t.Helper()
		snap, _, err := b.Build(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range snap.RayGroups {
			for _, c := range g.Rays {
				if c.RayId == id {
					return c.State
				}
			}
		}
		return edgev1.RayState_RAY_STATE_UNSPECIFIED
	}

	kind := adminapi.EnrollmentTokenCreateKindRay
	resp, err := svc.AdminHandlers().CreateEnrollmentToken(ctx, adminapi.CreateEnrollmentTokenRequestObject{
		Body: &adminapi.EnrollmentTokenCreate{Kind: &kind, RayGroupId: &group}})
	if err != nil {
		t.Fatal(err)
	}
	issued, ok := resp.(adminapi.CreateEnrollmentToken201JSONResponse)
	if !ok {
		t.Fatalf("create token: %T", resp)
	}
	before, err := store.CurrentRevision(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := svc.EnrollmentServer().Enroll(ctx, enrollRequest(t, issued.Body.Token))
	if err != nil {
		t.Fatal(err)
	}
	id := enrolled.GetRayId()
	if rev, _ := store.CurrentRevision(ctx, app); rev <= before {
		t.Fatalf("revision %d after enrollment, was %d", rev, before)
	}
	row, err := store.GetRay(ctx, app, id, false)
	if err != nil {
		t.Fatalf("rays row: %v", err)
	}
	if row.RayGroupID != group.String() || *row.Hostname != "conn-b.internal.example.com" || *row.SoftwareVersion != "1.2.0" ||
		row.CertificateSerial == nil || !row.CertificateNotAfter.Equal(enrolled.GetNotAfter().AsTime()) {
		t.Fatalf("rays row: %+v", row)
	}
	if got := edgeState(id); got != edgev1.RayState_RAY_STATE_ACTIVE {
		t.Fatalf("edge state after enrollment: %v", got)
	}

	call := func(method, path, body string) (int, string) {
		t.Helper()
		req := httptest.NewRequest(method, "/api/admin/v1"+path, nil)
		if body != "" {
			req = httptest.NewRequest(method, "/api/admin/v1"+path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", coretest.Token("sa"))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	code, body := call(http.MethodGet, "/rays?ray_group_id="+group.String(), "")
	var list struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(body), &list); code != http.StatusOK || err != nil || len(list.Items) != 1 || list.Items[0].ID != id {
		t.Fatalf("Admin API list: %d %s", code, body)
	}
	enrolledRev, err := store.CurrentRevision(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := call(http.MethodPost, "/rays/"+id+":revoke", `{"reason":"decommissioned"}`); code != http.StatusOK {
		t.Fatalf("revoke: %d %s", code, body)
	}
	if rev, _ := store.CurrentRevision(ctx, app); rev <= enrolledRev {
		t.Fatalf("revision %d after revocation, was %d", rev, enrolledRev)
	}
	// WS11 lists the certificate as revoked for the data planes.
	tb, err := svc.TrustBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range tb.GetRevokedCertificateSerials() {
		if strings.EqualFold(s, *row.CertificateSerial) {
			found = true
		}
	}
	if !found {
		t.Fatalf("serial %s not in the revoked serials %v", *row.CertificateSerial, tb.GetRevokedCertificateSerials())
	}
	if got := edgeState(id); got != edgev1.RayState_RAY_STATE_REVOKED {
		t.Fatalf("edge state after revocation: %v", got)
	}
}
