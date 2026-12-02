package policy

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
)

// remoteApp is a remote application with the given remote options (the
// Admin API representation, as JSON).
func remoteApp(t testing.TB, id, protocol, policyID, remoteJSON string) adminapi.Application {
	t.Helper()
	a := app(id, protocol+"-app", policyID)
	a.Protocol = adminapi.ApplicationProtocol(protocol)
	if remoteJSON != "" {
		var wrap adminapi.Application
		if err := json.Unmarshal([]byte(`{"remote":`+remoteJSON+`}`), &wrap); err != nil {
			t.Fatal(err)
		}
		a.Remote = wrap.Remote
	}
	return a
}

// rayKey is a ray credential key pair (IF-4).
type rayKey struct {
	id   string
	priv *ecdh.PrivateKey
}

func newRayKey(t testing.TB) rayKey {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return rayKey{id: uuid.Must(uuid.NewV7()).String(), priv: k}
}

func (k rayKey) public() contracts.RayCredentialKey {
	pub := k.priv.PublicKey().Bytes()
	sum := sha256.Sum256(pub)
	return contracts.RayCredentialKey{RayID: k.id, KeyID: base64.RawURLEncoding.EncodeToString(sum[:16]), PublicKey: pub}
}

type fakeCredentials struct {
	creds *tunnelv1.RemoteCredentials
	err   error
}

func (f fakeCredentials) ApplicationCredentials(context.Context, string) (*tunnelv1.RemoteCredentials, error) {
	if f.err != nil {
		return nil, f.err
	}
	return proto.Clone(f.creds).(*tunnelv1.RemoteCredentials), nil
}

type fakeRayKeys struct {
	group string
	keys  []contracts.RayCredentialKey
	err   error
}

func (f *fakeRayKeys) RayCredentialKeys(_ context.Context, group string) ([]contracts.RayCredentialKey, error) {
	f.group = group
	return f.keys, f.err
}

// openSealed opens SealedCredentials as a ray does
// (api/spec/remote-channel.md section 6.1 step 4).
func openSealed(sc *tunnelv1.SealedCredentials, jti, appID string, k rayKey) (*tunnelv1.RemoteCredentials, error) {
	kid := k.public().KeyID
	for _, r := range sc.GetRecipients() {
		if r.GetRayId() != k.id || r.GetRecipientKeyId() != kid {
			continue
		}
		hk, err := hpke.NewDHKEMPrivateKey(k.priv)
		if err != nil {
			return nil, err
		}
		rc, err := hpke.NewRecipient(r.GetEncapsulatedKey(), hk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("zeroray/remote-credentials-key/v1"))
		if err != nil {
			return nil, err
		}
		ck, err := rc.Open([]byte(jti+"\x00"+appID+"\x00"+k.id), r.GetSealedContentKey())
		if err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(ck)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		pt, err := gcm.Open(nil, make([]byte, 12), sc.GetCiphertext(), []byte("zeroray/remote-credentials/v1\x00"+jti+"\x00"+appID))
		if err != nil {
			return nil, err
		}
		var out tunnelv1.RemoteCredentials
		return &out, proto.Unmarshal(pt, &out)
	}
	return nil, errors.New("no recipient entry")
}

// verifyParams checks the signature of the envelope with the fake
// signer's key and returns the parameters.
func verifyParams(t *testing.T, h *harness, sm *commonv1.SignedMessage) *tunnelv1.RemoteConnectionParameters {
	t.Helper()
	if sm == nil {
		t.Fatal("no remote parameters")
	}
	if sm.PayloadType != "zeroray.tunnel.v1.RemoteConnectionParameters" {
		t.Fatalf("payload type %q", sm.PayloadType)
	}
	pub := h.signer.key.Key.Public().(ed25519.PublicKey)
	input := append(append(append(append([]byte("zeroray.signed.v1"), 0), sm.PayloadType...), 0), sm.Payload...)
	if !ed25519.Verify(pub, input, sm.Signature) || sm.KeyId != agent.GrantKeyID(pub) {
		t.Fatal("remote parameters signature does not verify")
	}
	var p tunnelv1.RemoteConnectionParameters
	if err := proto.Unmarshal(sm.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return &p
}

// TestRemoteParameters_IF3: for an allowed remote application Authorize and
// RenewGrant return RemoteConnectionParameters signed with ConfigSigner and
// bound to the grant: application, jti, expiry, protocol, the clipboard and
// file transfer flags (FR-ACC-05), the RDP options mapped to gateway
// parameters, and the stored credentials (FR-ACC-06) sealed with HPKE to
// every ray credential key of the group, so only those rays
// open them and a copy cannot move to another grant (section 6.1, ADR-0003
// decision 9, NFR-SEC-03; issue #137).
func TestRemoteParameters_IF3(t *testing.T) {
	k1, k2 := newRayKey(t), newRayKey(t)
	stranger := newRayKey(t)
	keys := &fakeRayKeys{keys: []contracts.RayCredentialKey{
		k1.public(), k2.public(),
		{RayID: uuid.Must(uuid.NewV7()).String(), KeyID: "broken", PublicKey: []byte{4, 1, 2}},
	}}
	stored := &tunnelv1.RemoteCredentials{Username: "svc-rdp", Password: "correct horse", Domain: "CORP"}
	h := newHarnessWith(t, nil, func(c *Config) {
		c.Credentials = fakeCredentials{creds: stored}
		c.RayKeys = keys
	})
	h.sessions.put(exToken, exampleSession(t))
	pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
	rdp := newAppID()
	h.apps.put(remoteApp(t, rdp, "rdp", pid, `{"clipboard":true,"file_transfer":false,
		"credentials":{"mode":"stored","username":"svc-rdp","password_set":true},
		"rdp":{"security":"nla","ignore_certificate":true,"domain":"CORP"}}`))
	c := edgev1.NewAccessServiceClient(serve(t, h))
	ctx := context.Background()

	r, err := c.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: rdp, Context: reqCtx()})
	if err != nil {
		t.Fatal(err)
	}
	g := r.Decision.GetGrant()
	if g == nil {
		t.Fatalf("denied: %v", r.Decision)
	}
	p := verifyParams(t, h, r.RemoteParameters)
	if p.ApplicationId != rdp || p.GrantJti != g.Jti || !p.ExpiresAt.AsTime().Equal(g.ExpiresAt.AsTime()) {
		t.Fatalf("binding: app %s jti %s exp %v, grant %s %v", p.ApplicationId, p.GrantJti, p.ExpiresAt.AsTime(), g.Jti, g.ExpiresAt.AsTime())
	}
	if p.Protocol != commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP || !p.Flags.GetClipboard() || p.Flags.GetFileTransfer() ||
		!proto.Equal(p.Flags, g.Flags) {
		t.Fatalf("protocol %v flags %v (grant %v)", p.Protocol, p.Flags, g.Flags)
	}
	if len(p.ProtocolOptions) != 2 || p.ProtocolOptions["security"] != "nla" || p.ProtocolOptions["ignore-cert"] != "true" {
		t.Fatalf("protocol options %v", p.ProtocolOptions)
	}
	if p.CredentialsMode != tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_STORED || p.SshHostKey != "" {
		t.Fatalf("mode %v host key %q", p.CredentialsMode, p.SshHostKey)
	}
	if keys.group != exGroup {
		t.Fatalf("ray keys read for group %q, want the application's %s", keys.group, exGroup)
	}
	sc := p.SealedCredentials
	if len(sc.GetRecipients()) != 2 {
		t.Fatalf("%d recipients, want one per usable ray key", len(sc.GetRecipients()))
	}
	for _, k := range []rayKey{k1, k2} {
		got, err := openSealed(sc, g.Jti, rdp, k)
		if err != nil || !proto.Equal(got, stored) {
			t.Fatalf("ray %s opens %v, %v", k.id, got, err)
		}
	}
	if _, err := openSealed(sc, g.Jti, rdp, stranger); err == nil {
		t.Fatal("a ray outside the group opened the credentials")
	}
	if _, err := openSealed(sc, newAppID(), rdp, k1); err == nil {
		t.Fatal("sealed credentials opened for another grant")
	}
	if bytes.Contains(r.RemoteParameters.Payload, []byte("correct horse")) {
		t.Fatal("credentials in plain text inside the parameters")
	}

	// RenewGrant binds fresh parameters to the new grant.
	rr, err := c.RenewGrant(ctx, &edgev1.RenewGrantRequest{SessionToken: exToken, ApplicationId: rdp, PreviousJti: g.Jti, Context: reqCtx()})
	if err != nil {
		t.Fatal(err)
	}
	ng := rr.Decision.GetGrant()
	if ng == nil || ng.Jti == g.Jti {
		t.Fatalf("renewal: %v", rr.Decision)
	}
	np := verifyParams(t, h, rr.RemoteParameters)
	if np.GrantJti != ng.Jti || !np.ExpiresAt.AsTime().Equal(ng.ExpiresAt.AsTime()) {
		t.Fatalf("renewed parameters bound to %s, want %s", np.GrantJti, ng.Jti)
	}
	if got, err := openSealed(np.SealedCredentials, ng.Jti, rdp, k1); err != nil || !proto.Equal(got, stored) {
		t.Fatalf("renewed credentials: %v %v", got, err)
	}

	// SSH with prompted credentials: no sealed copy; telnet the same.
	ssh := newAppID()
	h.apps.put(remoteApp(t, ssh, "ssh", pid, `{"file_transfer":true,"credentials":{"mode":"prompt"}}`))
	r, err = c.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: ssh, Context: reqCtx()})
	if err != nil || r.Decision.GetGrant() == nil {
		t.Fatalf("ssh: %v %v", r, err)
	}
	p = verifyParams(t, h, r.RemoteParameters)
	if p.Protocol != commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH || p.CredentialsMode != tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_PROMPT ||
		p.SealedCredentials != nil || len(p.ProtocolOptions) != 0 || !p.Flags.GetFileTransfer() || p.Flags.GetClipboard() {
		t.Fatalf("ssh parameters %v", p)
	}
	// A pinned SSH host key travels to the ray (section 5.6, #138).
	// Application.remote carries the key itself only after the contract
	// change of #138; before it the field is not representable.
	const hostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	pinned := remoteApp(t, newAppID(), "ssh", pid, `{"credentials":{"mode":"prompt"},"ssh_host_key":{"algorithm":"ssh-ed25519","public_key":"`+hostKey+`"}}`)
	h.apps.put(pinned)
	r, _ = c.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: pinned.Id.String(), Context: reqCtx()})
	want := ""
	if sshHostKey(pinned) != "" {
		want = hostKey
	} else {
		t.Log("Application.remote has no ssh_host_key.public_key yet (#138); checking that no key is sent")
	}
	if p := verifyParams(t, h, r.RemoteParameters); p.SshHostKey != want {
		t.Fatalf("ssh_host_key %q, want %q", p.SshHostKey, want)
	}

	telnet := newAppID()
	h.apps.put(remoteApp(t, telnet, "telnet", pid, ""))
	r, _ = c.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: telnet, Context: reqCtx()})
	if p := verifyParams(t, h, r.RemoteParameters); p.CredentialsMode != tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_PROMPT {
		t.Fatalf("telnet without remote options: %v", p)
	}

	// Web applications get no remote parameters; denials neither.
	web := newAppID()
	h.apps.put(app(web, "wiki", pid))
	if r, _ := c.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: web, Context: reqCtx()}); r.Decision.GetGrant() == nil || r.RemoteParameters != nil {
		t.Fatalf("web application: %v", r)
	}
	closed := newAppID()
	h.apps.put(remoteApp(t, closed, "vnc", "", ""))
	if r, _ := c.Authorize(ctx, &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: closed, Context: reqCtx()}); r.Decision.GetGrant() != nil || r.RemoteParameters != nil {
		t.Fatalf("denied remote application: %v", r)
	}
}

// TestRemoteParametersFailClosed_IF3: when the parameters cannot be built
// (no signer, a failing signer, credential source or key source) the
// decision denies with reason error instead of allowing a session the data
// plane would close (FR-POL-01). Missing stored credentials or an empty
// group still produce parameters, which the ray rejects with
// CREDENTIALS_UNAVAILABLE (remote-channel.md section 6.1 step 5).
func TestRemoteParametersFailClosed_IF3(t *testing.T) {
	boom := errors.New("boom")
	cases := []struct {
		name  string
		mod   func(c *Config)
		allow bool
	}{
		{name: "signer fails", mod: func(c *Config) { c.Signer.(*fakeSigner).signFail = boom }},
		{name: "no config signer", mod: func(c *Config) { c.Signer = grantOnlySigner{c.Signer.(*fakeSigner)} }},
		{name: "credential source fails", mod: func(c *Config) { c.Credentials = fakeCredentials{err: boom} }},
		{name: "key source fails", mod: func(c *Config) { c.RayKeys = &fakeRayKeys{err: boom} }},
		{name: "no stored credentials", mod: func(c *Config) { c.Credentials = fakeCredentials{err: contracts.ErrNotFound} }, allow: true},
		{name: "no ray keys", mod: func(c *Config) { c.RayKeys = &fakeRayKeys{} }, allow: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarnessWith(t, nil, func(c *Config) {
				c.Credentials = fakeCredentials{creds: &tunnelv1.RemoteCredentials{Username: "u", Password: "p"}}
				c.RayKeys = &fakeRayKeys{keys: []contracts.RayCredentialKey{newRayKey(t).public()}}
				tc.mod(c)
			})
			h.sessions.put(exToken, exampleSession(t))
			pid := h.createPolicy(t, "Ops", KindPolicy, groupRule("grp-ops"))
			id := newAppID()
			h.apps.put(remoteApp(t, id, "rdp", pid, `{"credentials":{"mode":"stored","username":"u","password_set":true}}`))
			c := edgev1.NewAccessServiceClient(serve(t, h))
			r, err := c.Authorize(context.Background(), &edgev1.AuthorizeRequest{SessionToken: exToken, ApplicationId: id, Context: reqCtx()})
			if err != nil {
				t.Fatal(err)
			}
			if !tc.allow {
				if r.Decision.GetGrant() != nil || r.RemoteParameters != nil || r.Decision.GetDenial().GetReason() != edgev1.DenyReason_DENY_REASON_ERROR {
					t.Fatalf("want deny with reason error: %v", r)
				}
				return
			}
			if r.Decision.GetGrant() == nil {
				t.Fatalf("denied: %v", r.Decision)
			}
			p := verifyParams(t, h, r.RemoteParameters)
			if p.CredentialsMode != tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_STORED || len(p.GetSealedCredentials().GetRecipients()) != 0 {
				t.Fatalf("parameters %v", p)
			}
		})
	}
}

// grantOnlySigner signs grants but is no ConfigSigner.
type grantOnlySigner struct{ s *fakeSigner }

func (g grantOnlySigner) SignGrant(ctx context.Context, payload []byte) (string, string, error) {
	return g.s.SignGrant(ctx, payload)
}
