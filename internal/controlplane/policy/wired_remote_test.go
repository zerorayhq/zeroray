package policy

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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	adminv1 "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminapi"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
)

// TestRemoteParametersWired_IF3 builds the remote connection parameters
// from the parts the control plane binary wires (cmd/controlplane core.go):
// WS11's service as the grant signer, ConfigSigner and ray key
// source, WS1's Admin API storing the application with its credentials
// sealed by the envelope and reading them back as the credential source,
// and a ray enrolled through WS11's IF-4 Enroll with its credential
// key. Only the identity provider session (WS2) is a test double.
//
// The parameters verify like a ray verifies them (agent.VerifySigned
// against the component CA), carry the grant binding, flags (FR-ACC-05) and
// RDP options, and the enrolled ray opens the stored credentials
// (FR-ACC-06, remote-channel.md section 6.1; issue #137).
func TestRemoteParametersWired_IF3(t *testing.T) {
	pgMu.Lock()
	defer pgMu.Unlock()
	_, app := coretest.StartAppDB(t)
	ctx := context.Background()
	kp, err := envelope.NewRandomSoftwareProvider("test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	sink, err := audit.New(app, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.New(pki.Config{AllowSoftwareKeys: true, TunnelEndpoints: []string{"tunnel.access.example.com:443"}}, pki.Deps{DB: app, Keys: pki.NewMemoryKeyStore(), Audit: sink})
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}

	srv := &adminapi.Server{Store: store.New(app), Envelope: env, BaseDomain: "access.example.com", Auth: coretest.Authenticator}
	h := newHarnessWith(t, &PGStore{Pool: app}, func(c *Config) {
		c.Signer = ca // also the ConfigSigner and RayKeySource
		c.Applications = adminapi.Reader{S: srv}
		c.Credentials = srv
	})
	srv.Hosted.PoliciesHandlers = h.svc.AdminHandlers()
	srv.Policies, srv.Revoker = h.svc, h.svc.Revoker()
	handler, err := srv.Handler()
	if err != nil {
		t.Fatal(err)
	}
	cp := httptest.NewServer(handler)
	t.Cleanup(cp.Close)
	call := func(method, path, token, body string, header map[string]string) (int, http.Header, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, cp.URL+"/api/admin/v1"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := cp.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, b
	}
	create := func(path, token string, body any) string {
		t.Helper()
		raw, _ := json.Marshal(body)
		code, _, b := call(http.MethodPost, path, token, string(raw), nil)
		var out struct {
			ID string `json:"id"`
		}
		if code != http.StatusCreated || json.Unmarshal(b, &out) != nil || out.ID == "" {
			t.Fatalf("POST %s: %d %s", path, code, b)
		}
		return out.ID
	}
	pa, sa := coretest.Token("pa"), coretest.Token("sa")

	group := create("/ray-groups", sa, map[string]any{"name": "dmz"})
	const password = "correct horse battery staple"
	rdp := create("/applications", sa, map[string]any{
		"name": "Jump host", "slug": "jump", "protocol": "rdp", "ray_group_id": group,
		"target": map[string]any{"host": "jump.internal.example.com", "port": 3389},
		"remote": map[string]any{
			"clipboard": true, "file_transfer": false,
			"credentials": map[string]any{"mode": "stored", "username": "svc-rdp", "password": password},
			"rdp":         map[string]any{"security": "nla", "ignore_certificate": true, "domain": "CORP"},
		},
	})
	var doc map[string]any
	_ = json.Unmarshal([]byte(`{"schema":"zeroray.policy/v1","root":`+groupRule("grp-ops")+`}`), &doc)
	pid := create("/policies", pa, map[string]any{"name": "Ops", "kind": KindPolicy, "document": doc})
	_, hdr, _ := call(http.MethodGet, "/applications/"+rdp, pa, "", nil)
	if code, _, b := call(http.MethodPut, "/applications/"+rdp+"/policy", pa, `{"policy_id":"`+pid+`"}`, map[string]string{"If-Match": hdr.Get("ETag")}); code != http.StatusOK {
		t.Fatalf("assign policy: %d %s", code, b)
	}

	// A ray of the group enrolls with its credential key (IF-4).
	gid := uuid.MustParse(group)
	kind := adminv1.EnrollmentTokenCreateKindRay
	tr, err := ca.AdminHandlers().CreateEnrollmentToken(ctx, adminv1.CreateEnrollmentTokenRequestObject{Body: &adminv1.EnrollmentTokenCreate{Kind: &kind, RayGroupId: &gid}})
	if err != nil {
		t.Fatal(err)
	}
	tok, ok := tr.(adminv1.CreateEnrollmentToken201JSONResponse)
	if !ok {
		t.Fatalf("enrollment token: %T", tr)
	}
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "zeroray-ray"}}, tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credPub := cred.PublicKey().Bytes()
	sum := sha256.Sum256(csr)
	digest := sha256.Sum256(append(append(append([]byte("zeroray/ray-credential-key/v1"), 0), credPub...), sum[:]...))
	proof, err := ecdsa.SignASN1(rand.Reader, tlsKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := ca.EnrollmentServer().Enroll(ctx, &edgev1.EnrollRequest{
		Token: tok.Body.Token, CsrPem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
		Hostname: "ray-1", Version: "1.0.0", ClientIp: "192.0.2.10", RequestId: "req-enroll",
		CredentialPublicKey: credPub, CredentialKeyProof: proof,
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	ray := rayKey{id: enrolled.GetRayId(), priv: cred}

	h.sessions.put(exToken, exampleSession(t))
	c := edgev1.NewAccessServiceClient(serve(t, h))
	r, err := c.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: rdp, Context: reqCtx()})
	if err != nil {
		t.Fatal(err)
	}
	g := r.Decision.GetGrant()
	if g == nil {
		t.Fatalf("denied: %v", r.Decision)
	}
	// The grant verifies with WS11's grant keys.
	ks, err := ca.GrantKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var keys []grant.Key
	for _, k := range ks.GetKeys() {
		keys = append(keys, grant.Key{KID: k.GetKeyId(), Public: k.GetPublicKey(), NotBefore: k.GetNotBefore().AsTime(), NotAfter: k.GetNotAfter().AsTime()})
	}
	v := &grant.Verifier{Keys: keys, ExpectedGroup: func(a string) (string, bool) { return group, a == rdp }}
	if _, err := v.Verify(g.Token, h.clock.Now()); err != nil {
		t.Fatalf("grant: %v", err)
	}

	// The ray verifies the envelope against the component CA.
	roots, err := ca.ComponentCAPool(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := agent.VerifySigned(r.RemoteParameters, "zeroray.tunnel.v1.RemoteConnectionParameters", roots)
	if err != nil {
		t.Fatalf("ray rejects the parameters: %v", err)
	}
	var p tunnelv1.RemoteConnectionParameters
	if err := proto.Unmarshal(payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.ApplicationId != rdp || p.GrantJti != g.Jti || !p.ExpiresAt.AsTime().Equal(g.ExpiresAt.AsTime()) ||
		p.Protocol != commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP || !p.Flags.GetClipboard() || p.Flags.GetFileTransfer() ||
		p.ProtocolOptions["security"] != "nla" || p.ProtocolOptions["ignore-cert"] != "true" ||
		p.CredentialsMode != tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_STORED {
		t.Fatalf("parameters %v", &p)
	}
	if strings.Contains(string(payload), password) {
		t.Fatal("password in plain text inside the parameters")
	}
	if n := len(p.GetSealedCredentials().GetRecipients()); n != 1 {
		t.Fatalf("%d recipients, want the one enrolled ray", n)
	}
	creds, err := openSealed(p.SealedCredentials, g.Jti, rdp, ray)
	if err != nil {
		t.Fatalf("enrolled ray cannot open the credentials: %v", err)
	}
	if creds.Username != "svc-rdp" || creds.Password != password || creds.Domain != "CORP" {
		t.Fatalf("credentials %v", creds)
	}
}
