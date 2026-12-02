package policy

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

// remoteParametersType is the SignedMessage payload type of the remote
// connection parameters (IF-3, ADR-0003 decision 5).
const remoteParametersType = "zeroray.tunnel.v1.RemoteConnectionParameters"

// Byte layout of stored credentials sealed to the rays of the
// application's group (api/spec/remote-channel.md section 6.1).
const (
	credentialsContentAAD = "zeroray/remote-credentials/v1"
	credentialsHPKEInfo   = "zeroray/remote-credentials-key/v1"
	contentKeySize        = 32
)

// remote builds the signed remote connection parameters of Authorize and
// RenewGrant (IF-2, IF-3, section 5.6, issue #137).
type remote struct {
	signer      contracts.ConfigSigner                // WS11
	credentials contracts.ApplicationCredentialSource // WS1
	keys        contracts.RayKeySource                // WS11
}

func isRemote(app adminapi.Application) bool {
	switch app.Protocol {
	case adminapi.ApplicationProtocolRdp, adminapi.ApplicationProtocolVnc, adminapi.ApplicationProtocolSsh, adminapi.ApplicationProtocolTelnet:
		return true
	}
	return false
}

// credentialsMode is the credential source of a remote application; the
// user is prompted unless the application stores credentials (FR-ACC-06).
func credentialsMode(app adminapi.Application) tunnelv1.RemoteCredentialsMode {
	if r := app.Remote; r != nil && r.Credentials != nil && r.Credentials.Mode == adminapi.ApplicationRemoteCredentialsModeStored {
		return tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_STORED
	}
	return tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_PROMPT
}

// protocolOptions maps the application settings to protocol gateway
// parameter names; the ray applies only names on its allow-list.
func protocolOptions(app adminapi.Application) map[string]string {
	out := map[string]string{}
	if r := app.Remote; r != nil && r.Rdp != nil && app.Protocol == adminapi.ApplicationProtocolRdp {
		if r.Rdp.Security != nil && *r.Rdp.Security != "" {
			out["security"] = string(*r.Rdp.Security)
		}
		if r.Rdp.IgnoreCertificate != nil && *r.Rdp.IgnoreCertificate {
			out["ignore-cert"] = "true"
		}
	}
	return out
}

// sshHostKey returns the pinned host key of an SSH application in OpenSSH
// known_hosts form, empty before first use (section 5.6, #138). It reads
// remote.ssh_host_key.public_key through JSON so that it does not depend
// on the generated type of Application.remote.
func sshHostKey(app adminapi.Application) string {
	if app.Protocol != adminapi.ApplicationProtocolSsh || app.Remote == nil {
		return ""
	}
	raw, err := json.Marshal(app.Remote)
	if err != nil {
		return ""
	}
	var v struct {
		SSHHostKey *struct {
			PublicKey string `json:"public_key"`
		} `json:"ssh_host_key"`
	}
	if json.Unmarshal(raw, &v) != nil || v.SSHHostKey == nil {
		return ""
	}
	return v.SSHHostKey.PublicKey
}

// parameters returns the signed parameters bound to the grant g of the
// remote application app. Missing stored credentials or ray keys
// still produce parameters: the ray then rejects the stream with
// CREDENTIALS_UNAVAILABLE and the data plane reports it (remote-channel.md
// section 6.1 step 5). A failing source or signer is an error, so the
// decision fails closed.
func (r *remote) parameters(ctx context.Context, app adminapi.Application, g *edgev1.AccessGrant) (*commonv1.SignedMessage, []string, error) {
	if r == nil || r.signer == nil {
		return nil, nil, errors.New("no signer for remote connection parameters")
	}
	p := &tunnelv1.RemoteConnectionParameters{
		ApplicationId:   g.GetApplicationId(),
		GrantJti:        g.GetJti(),
		ExpiresAt:       timestamppb.New(g.GetExpiresAt().AsTime()),
		Protocol:        protocolOf(app),
		Flags:           &commonv1.GrantFlags{Clipboard: g.GetFlags().GetClipboard(), FileTransfer: g.GetFlags().GetFileTransfer()},
		ProtocolOptions: protocolOptions(app),
		CredentialsMode: credentialsMode(app),
		SshHostKey:      sshHostKey(app),
	}
	var warnings []string
	if p.CredentialsMode == tunnelv1.RemoteCredentialsMode_REMOTE_CREDENTIALS_MODE_STORED {
		sealed, warn, err := r.seal(ctx, app, g)
		if err != nil {
			return nil, nil, err
		}
		p.SealedCredentials, warnings = sealed, warn
	}
	payload, err := proto.Marshal(p)
	if err != nil {
		return nil, nil, err
	}
	sm, err := r.signer.Sign(ctx, remoteParametersType, payload)
	if err != nil {
		return nil, nil, fmt.Errorf("sign remote connection parameters: %w", err)
	}
	if sm.GetPayloadType() != remoteParametersType || len(sm.GetSignature()) == 0 {
		return nil, nil, errors.New("sign remote connection parameters: signer returned no signature")
	}
	return sm, warnings, nil
}

// seal encrypts the stored credentials once under a fresh content key and
// seals that key with HPKE to the current credential key of every active
// ray of the group (remote-channel.md section 6.1 step 2).
func (r *remote) seal(ctx context.Context, app adminapi.Application, g *edgev1.AccessGrant) (*tunnelv1.SealedCredentials, []string, error) {
	if r.credentials == nil {
		return nil, []string{"no credential source; stored credentials not sealed"}, nil
	}
	creds, err := r.credentials.ApplicationCredentials(ctx, g.GetApplicationId())
	if errors.Is(err, contracts.ErrNotFound) {
		return nil, []string{"application stores no credentials"}, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read application credentials: %w", err)
	}
	var keys []contracts.RayCredentialKey
	if r.keys != nil {
		if keys, err = r.keys.RayCredentialKeys(ctx, g.GetRayGroupId()); err != nil {
			return nil, nil, fmt.Errorf("read ray credential keys: %w", err)
		}
	}
	sealed, skipped, err := sealCredentials(creds, g.GetJti(), g.GetApplicationId(), keys)
	if err != nil {
		return nil, nil, err
	}
	var warnings []string
	if len(sealed.Recipients) == 0 {
		warnings = append(warnings, "no ray credential key in the group; stored credentials sealed to nobody")
	}
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("%d ray credential keys unusable", skipped))
	}
	return sealed, warnings, nil
}

// sealCredentials implements the sealing of remote-channel.md section 6.1.
// It returns the number of keys it could not use.
func sealCredentials(creds *tunnelv1.RemoteCredentials, jti, appID string, keys []contracts.RayCredentialKey) (*tunnelv1.SealedCredentials, int, error) {
	plain, err := proto.Marshal(creds)
	if err != nil {
		return nil, 0, err
	}
	contentKey := make([]byte, contentKeySize)
	if _, err := rand.Read(contentKey); err != nil {
		return nil, 0, err
	}
	block, err := aes.NewCipher(contentKey)
	if err != nil {
		return nil, 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, 0, err
	}
	// The content key is random and used exactly once, so the zero nonce
	// the specification fixes is safe (remote-channel.md section 6.1).
	nonce := make([]byte, gcm.NonceSize())
	out := &tunnelv1.SealedCredentials{
		Ciphertext: gcm.Seal(nil, nonce, plain, []byte(credentialsContentAAD+"\x00"+jti+"\x00"+appID)), //nolint:gosec // single-use random key, zero nonce fixed by IF-3
	}
	clear(plain)
	kem := hpke.DHKEM(ecdh.P256())
	skipped := 0
	for _, k := range keys {
		pub, err := kem.NewPublicKey(k.PublicKey)
		if err != nil || k.RayID == "" || k.KeyID == "" {
			skipped++
			continue
		}
		enc, sender, err := hpke.NewSender(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(credentialsHPKEInfo))
		if err != nil {
			return nil, 0, err
		}
		sealedKey, err := sender.Seal([]byte(jti+"\x00"+appID+"\x00"+k.RayID), contentKey)
		if err != nil {
			return nil, 0, err
		}
		out.Recipients = append(out.Recipients, &tunnelv1.CredentialKeyRecipient{
			RayId: k.RayID, RecipientKeyId: k.KeyID, EncapsulatedKey: enc, SealedContentKey: sealedKey,
		})
	}
	clear(contentKey)
	return out, skipped, nil
}
