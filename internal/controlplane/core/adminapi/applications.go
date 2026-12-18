package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/oapi-codegen/nullable"
	"google.golang.org/protobuf/proto"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/contracts/hostkey"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/hostkeys"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/mergepatch"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// The option objects of an application as stored (non-secret parts of the
// Admin API representation).
type httpOptions struct {
	TLSVerify             *bool   `json:"tls_verify,omitempty"`
	CABundlePEM           *string `json:"ca_bundle_pem,omitempty"`
	TLSServerName         *string `json:"tls_server_name,omitempty"`
	RequestTimeoutSeconds *int    `json:"request_timeout_seconds,omitempty"`
	MaxRequestBodyBytes   *int    `json:"max_request_body_bytes,omitempty"`
	IdentityHeaders       *bool   `json:"identity_headers,omitempty"`
	PreserveHost          *bool   `json:"preserve_host,omitempty"`
}

type remoteCredentials struct {
	Mode     string  `json:"mode"`
	Username *string `json:"username,omitempty"`
}

type rdpOptions struct {
	Security          *string `json:"security,omitempty"`
	Domain            *string `json:"domain,omitempty"`
	IgnoreCertificate *bool   `json:"ignore_certificate,omitempty"`
}

type recordingOptions struct {
	Mode          *string `json:"mode,omitempty"`
	RetentionDays *int    `json:"retention_days"`
}

type remoteOptions struct {
	Clipboard    *bool              `json:"clipboard,omitempty"`
	FileTransfer *bool              `json:"file_transfer,omitempty"`
	Credentials  *remoteCredentials `json:"credentials,omitempty"`
	RDP          *rdpOptions        `json:"rdp,omitempty"`
	Recording    *recordingOptions  `json:"recording,omitempty"`
	SSHHostKey   json.RawMessage    `json:"ssh_host_key,omitempty"`
}

// secrets are the write-only credential fields of a request.
type secrets struct {
	Password, PrivateKeyPEM, PrivateKeyPassphrase *string
}

func (s secrets) any() bool {
	return s.Password != nil || s.PrivateKeyPEM != nil || s.PrivateKeyPassphrase != nil
}

func (s secrets) names() []string {
	var n []string
	if s.Password != nil {
		n = append(n, "password")
	}
	if s.PrivateKeyPEM != nil {
		n = append(n, "private_key_pem")
	}
	if s.PrivateKeyPassphrase != nil {
		n = append(n, "private_key_passphrase")
	}
	return n
}

func isHTTP(protocol string) bool { return protocol == "http" || protocol == "https" }

// convert re-marshals between structurally identical JSON types (the
// generated request types and the stored option types).
func convert(from, to any) error {
	raw, err := json.Marshal(from)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, to)
}

func marshalOpt(v any) ([]byte, error) {
	if v == nil {
		return nil, nil
	}
	return json.Marshal(v)
}

// applicationToAPI renders a stored application.
func (s *Server) applicationToAPI(a store.Application) (adminapi.Application, error) {
	out := adminapi.Application{
		Id:          ptr(rid(a.ID)),
		Name:        a.Name,
		Description: a.Description,
		Slug:        a.Slug,
		Protocol:    adminapi.ApplicationProtocol(a.Protocol),
		RayGroupId:  rid(a.RayGroupID),
		PolicyId:    ridp(a.PolicyID),
		Enabled:     a.Enabled,
		CreatedAt:   ptr(a.CreatedAt.UTC()),
		UpdatedAt:   ptr(a.UpdatedAt.UTC()),
		Etag:        ptr(ETag(a.Version)),
		ManagedBy:   managedByToAPI(a.ManagedBy),
	}
	if s.BaseDomain != "" {
		out.Hostname = ptr(a.Slug + "." + s.BaseDomain)
	}
	out.Target.Host = a.TargetHost
	out.Target.Port = a.TargetPort
	if a.HTTPOptions != nil {
		if err := json.Unmarshal(a.HTTPOptions, &out.Http); err != nil {
			return out, err
		}
	}
	if a.RemoteOptions != nil {
		var ro remoteOptions
		if err := json.Unmarshal(a.RemoteOptions, &ro); err != nil {
			return out, err
		}
		if ro.SSHHostKey == nil {
			ro.SSHHostKey = json.RawMessage("null")
		}
		if err := convert(ro, &out.Remote); err != nil {
			return out, err
		}
		if out.Remote.Credentials != nil {
			out.Remote.Credentials.PasswordSet = ptr(a.PasswordSet)
			out.Remote.Credentials.PrivateKeySet = ptr(a.PrivateKeySet)
		}
	}
	return out, nil
}

// applyDefaults fills the documented defaults of the option objects.
func applyDefaults(a *store.Application, h *httpOptions, r *remoteOptions) {
	if isHTTP(a.Protocol) {
		if h == nil {
			h = &httpOptions{}
		}
		setDefault(&h.TLSVerify, true)
		setDefault(&h.RequestTimeoutSeconds, 60)
		setDefault(&h.MaxRequestBodyBytes, 104857600)
		setDefault(&h.IdentityHeaders, false)
		setDefault(&h.PreserveHost, false)
		a.HTTPOptions, _ = marshalOpt(h)
		a.RemoteOptions = nil
		return
	}
	if r == nil {
		r = &remoteOptions{}
	}
	setDefault(&r.Clipboard, false)
	setDefault(&r.FileTransfer, false)
	if r.Credentials == nil {
		r.Credentials = &remoteCredentials{Mode: "prompt"}
	}
	if r.Recording == nil {
		r.Recording = &recordingOptions{}
	}
	setDefault(&r.Recording.Mode, "off")
	if a.Protocol == "rdp" {
		if r.RDP == nil {
			r.RDP = &rdpOptions{}
		}
		setDefault(&r.RDP.Security, "nla")
		setDefault(&r.RDP.IgnoreCertificate, false)
	}
	a.RemoteOptions, _ = marshalOpt(r)
	a.HTTPOptions = nil
}

func setDefault[T any](p **T, v T) {
	if *p == nil {
		*p = &v
	}
}

// credentialsAAD binds sealed credentials to their application row.
func credentialsAAD(applicationID string) []byte {
	return []byte("zeroray/applications/credentials/" + applicationID)
}

// sealCredentials merges new secrets into the stored ones and seals them.
func (s *Server) sealCredentials(ctx context.Context, a *store.Application, sec secrets, username *string, clear bool) error {
	if clear {
		a.CredentialsSealed, a.PasswordSet, a.PrivateKeySet = nil, false, false
		return nil
	}
	if !sec.any() {
		return nil
	}
	if s.Envelope == nil {
		return problem.New(problem.KindUnavailable, "stored credentials need the PKCS#11 key provider, which is not configured")
	}
	creds := &tunnelv1.RemoteCredentials{}
	if a.CredentialsSealed != nil {
		plain, err := s.Envelope.Open(ctx, a.CredentialsSealed, credentialsAAD(a.ID))
		if err != nil {
			return fmt.Errorf("open stored credentials: %w", err)
		}
		if err := proto.Unmarshal(plain, creds); err != nil {
			return err
		}
	}
	if sec.Password != nil {
		creds.Password = *sec.Password
	}
	if sec.PrivateKeyPEM != nil {
		creds.SshPrivateKeyPem = *sec.PrivateKeyPEM
	}
	if sec.PrivateKeyPassphrase != nil {
		creds.SshPrivateKeyPassphrase = *sec.PrivateKeyPassphrase
	}
	if username != nil {
		creds.Username = *username
	}
	plain, err := proto.Marshal(creds)
	if err != nil {
		return err
	}
	sealed, err := s.Envelope.Seal(ctx, plain, credentialsAAD(a.ID))
	if err != nil {
		return fmt.Errorf("seal credentials: %w", err)
	}
	a.CredentialsSealed = sealed
	a.PasswordSet = creds.Password != ""
	a.PrivateKeySet = creds.SshPrivateKeyPem != ""
	return nil
}

// ApplicationCredentials implements contracts.ApplicationCredentialSource
// for WS3's credential sealing (FR-ACC-06, ADR-0003 decision 9).
func (s *Server) ApplicationCredentials(ctx context.Context, applicationID string) (*tunnelv1.RemoteCredentials, error) {
	a, err := store.GetApplication(ctx, s.Store.Pool, applicationID, false)
	if err != nil {
		return nil, err
	}
	if a.CredentialsSealed == nil || s.Envelope == nil {
		return nil, contracts.ErrNotFound
	}
	var ro remoteOptions
	if a.RemoteOptions != nil {
		if err := json.Unmarshal(a.RemoteOptions, &ro); err != nil {
			return nil, err
		}
	}
	if ro.Credentials == nil || ro.Credentials.Mode != "stored" {
		return nil, contracts.ErrNotFound
	}
	plain, err := s.Envelope.Open(ctx, a.CredentialsSealed, credentialsAAD(a.ID))
	if err != nil {
		return nil, err
	}
	creds := &tunnelv1.RemoteCredentials{}
	if err := proto.Unmarshal(plain, creds); err != nil {
		return nil, err
	}
	// The remote options are authoritative for the username, so a username
	// cleared by a merge patch is not taken from the sealed copy (issue
	// #190).
	creds.Username = ""
	if ro.Credentials.Username != nil {
		creds.Username = *ro.Credentials.Username
	}
	if ro.RDP != nil && ro.RDP.Domain != nil {
		creds.Domain = *ro.RDP.Domain
	}
	return creds, nil
}

// checkGroup verifies that a referenced ray group exists (422).
func checkGroup(ctx context.Context, tx pgx.Tx, id string) error {
	if _, err := store.GetRayGroup(ctx, tx, id, false); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fieldError("/ray_group_id", "no such ray group")
		}
		return err
	}
	return nil
}

func validateOptions(a store.Application, hasHTTP, hasRemote bool) error {
	if hasHTTP && !isHTTP(a.Protocol) {
		return fieldError("/http", "http options are only allowed for protocols http and https")
	}
	if hasRemote && isHTTP(a.Protocol) {
		return fieldError("/remote", "remote options are only allowed for protocols rdp, vnc, ssh and telnet")
	}
	if ReservedSlugs[a.Slug] {
		return fieldError("/slug", "reserved for the portal or the tunnel endpoint")
	}
	return nil
}

// validateAppCABundle checks a per-application trust bundle like the
// settings bundle, so it cannot break the configuration build.
func validateAppCABundle(pem *string) error {
	if pem == nil {
		return nil
	}
	if err := validateCABundle(*pem); err != nil {
		return fieldError("/http/ca_bundle_pem", err.Error())
	}
	return nil
}

// ReservedSlugs are the hostname labels of the portal and the tunnel
// endpoint under the base domain (section 5.4); an application using one
// would take over that origin.
var ReservedSlugs = map[string]bool{"portal": true, "tunnel": true}

func appTarget(a store.Application, hostname string) adminaudit.Target {
	name := a.Name
	if hostname != "" {
		name = hostname
	}
	return adminaudit.Target{Type: "application", ID: a.ID, Name: name}
}

// ListApplications implements GET /applications.
func (s *Server) ListApplications(ctx context.Context, req adminapi.ListApplicationsRequestObject) (adminapi.ListApplicationsResponseObject, error) {
	page, err := store.ParsePage(req.Params.Cursor, req.Params.Limit)
	if err != nil {
		return nil, badRequest(err)
	}
	var f store.ApplicationFilter
	if p := req.Params.Protocol; p != nil {
		f.Protocol = string(*p)
	}
	if p := req.Params.RayGroupId; p != nil {
		f.RayGroupID = p.String()
	}
	if p := req.Params.PolicyId; p != nil {
		f.PolicyID = p.String()
	}
	if p := req.Params.Q; p != nil {
		f.Query = *p
	}
	f.ManagedBy = store.ManagedByFilter{Tool: req.Params.ManagedByTool, ID: req.Params.ManagedById}
	rows, err := store.ListApplications(ctx, s.Store.Pool, page, f)
	if err != nil {
		return nil, err
	}
	out := adminapi.ListApplications200JSONResponse{Items: make([]adminapi.Application, 0, len(rows))}
	for _, r := range rows {
		a, err := s.applicationToAPI(r)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, a)
	}
	if len(rows) > 0 {
		if c := store.NextCursor(rows[len(rows)-1].ID, len(rows), page.Limit); c != "" {
			out.NextCursor = &c
		}
	}
	return out, nil
}

// GetApplication implements GET /applications/{id}.
func (s *Server) GetApplication(ctx context.Context, req adminapi.GetApplicationRequestObject) (adminapi.GetApplicationResponseObject, error) {
	row, err := store.GetApplication(ctx, s.Store.Pool, req.Id.String(), false)
	if err != nil {
		return nil, err
	}
	a, err := s.applicationToAPI(row)
	if err != nil {
		return nil, err
	}
	return adminapi.GetApplication200JSONResponse{Body: a, Headers: adminapi.GetApplication200ResponseHeaders{ETag: a.Etag}}, nil
}

// CreateApplication implements POST /applications. The application starts
// without a policy, so it is unreachable until a Policy Administrator
// assigns one (FR-POL-01, section 5.9).
func (s *Server) CreateApplication(ctx context.Context, req adminapi.CreateApplicationRequestObject) (adminapi.CreateApplicationResponseObject, error) {
	b := req.Body
	row := store.Application{
		ID:          store.NewID(),
		Name:        b.Name,
		Description: b.Description,
		Slug:        b.Slug,
		Protocol:    string(b.Protocol),
		TargetHost:  b.Target.Host,
		TargetPort:  b.Target.Port,
		RayGroupID:  b.RayGroupId.String(),
		Enabled:     true,
		ManagedBy:   managedByFromAPI(b.ManagedBy),
	}
	if b.Enabled != nil {
		row.Enabled = *b.Enabled
	}
	if err := validateOptions(row, b.Http != nil, b.Remote != nil); err != nil {
		return nil, err
	}
	if b.Http != nil {
		if err := validateAppCABundle(b.Http.CaBundlePem); err != nil {
			return nil, err
		}
	}
	var h *httpOptions
	var r *remoteOptions
	var sec secrets
	var username *string
	if b.Http != nil {
		h = &httpOptions{}
		if err := convert(b.Http, h); err != nil {
			return nil, err
		}
	}
	if b.Remote != nil {
		r = &remoteOptions{}
		if err := convert(b.Remote, r); err != nil {
			return nil, err
		}
		if c := b.Remote.Credentials; c != nil {
			sec = secrets{c.Password, c.PrivateKeyPem, c.PrivateKeyPassphrase}
			username = c.Username
			if sec.any() && c.Mode != "stored" {
				return nil, fieldError("/remote/credentials/mode", "secrets are only accepted with mode stored")
			}
		}
	}
	applyDefaults(&row, h, r)
	if err := s.sealCredentials(ctx, &row, sec, username, false); err != nil {
		return nil, err
	}
	var out adminapi.Application
	err := s.Store.Tx(ctx, func(tx pgx.Tx) error {
		if err := checkGroup(ctx, tx, row.RayGroupID); err != nil {
			return err
		}
		stored, err := store.InsertApplication(ctx, tx, row)
		if err != nil {
			return err
		}
		if out, err = s.applicationToAPI(stored); err != nil {
			return err
		}
		rev, err := store.BumpRevision(ctx, tx, "application created")
		if err != nil {
			return err
		}
		// Every configuration from this revision on carries the new
		// application, so a host key report from an older one cannot be
		// about it (ADR-0050 decision 12).
		if err := store.SetSSHHostKeyResetRevision(ctx, tx, stored.ID, rev); err != nil {
			return err
		}
		extra := map[string]any{}
		if names := sec.names(); len(names) > 0 {
			extra["secrets_set"] = names
		}
		ev, err := adminaudit.New(ctx, adminaudit.ActionCreate, appTarget(stored, deref(out.Hostname)), nil, out, extra)
		if err != nil {
			return err
		}
		return adminaudit.Append(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	loc := "/api/admin/v1/applications/" + out.Id.String()
	return adminapi.CreateApplication201JSONResponse{Body: out, Headers: adminapi.CreateApplication201ResponseHeaders{ETag: out.Etag, Location: &loc}}, nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// UpdateApplication implements PATCH /applications/{id} (JSON merge patch).
// Target and TLS verification changes are recorded with before and after
// values (FR-AUD-02, FR-ACC-07).
func (s *Server) UpdateApplication(ctx context.Context, req adminapi.UpdateApplicationRequestObject) (adminapi.UpdateApplicationResponseObject, error) {
	b := req.Body
	var out adminapi.Application
	queued := false
	err := s.Store.Tx(ctx, func(tx pgx.Tx) error {
		cur, err := store.GetApplication(ctx, tx, req.Id.String(), true)
		if err != nil {
			return err
		}
		if err := checkIfMatch(req.Params.IfMatch, cur.Version); err != nil {
			return err
		}
		before, err := s.applicationToAPI(cur)
		if err != nil {
			return err
		}
		next := cur
		if b.Name != nil {
			next.Name = *b.Name
		}
		mergepatch.Ptr(&next.Description, b.Description)
		if b.Slug != nil {
			next.Slug = *b.Slug
		}
		if b.Protocol != nil {
			next.Protocol = string(*b.Protocol)
		}
		if b.Target != nil {
			if b.Target.Host != nil {
				next.TargetHost = *b.Target.Host
			}
			if b.Target.Port != nil {
				next.TargetPort = *b.Target.Port
			}
		}
		if b.RayGroupId != nil {
			next.RayGroupID = b.RayGroupId.String()
			if err := checkGroup(ctx, tx, next.RayGroupID); err != nil {
				return err
			}
		}
		if b.Enabled != nil {
			next.Enabled = *b.Enabled
		}
		patchManagedBy(&next.ManagedBy, b.ManagedBy)
		if err := validateOptions(next, b.Http != nil, b.Remote != nil); err != nil {
			return err
		}
		if b.Http != nil {
			if err := validateAppCABundle(mergepatch.Get(b.Http.CaBundlePem)); err != nil {
				return err
			}
		}
		protocolFamilyChanged := isHTTP(next.Protocol) != isHTTP(cur.Protocol)
		var h *httpOptions
		var r *remoteOptions
		if isHTTP(next.Protocol) && !protocolFamilyChanged && cur.HTTPOptions != nil {
			h = &httpOptions{}
			if err := json.Unmarshal(cur.HTTPOptions, h); err != nil {
				return err
			}
		}
		if !isHTTP(next.Protocol) && !protocolFamilyChanged && cur.RemoteOptions != nil {
			r = &remoteOptions{}
			if err := json.Unmarshal(cur.RemoteOptions, r); err != nil {
				return err
			}
		}
		if b.Http != nil {
			if h == nil {
				h = &httpOptions{}
			}
			if err := mergeJSON(h, b.Http); err != nil {
				return err
			}
		}
		var sec secrets
		var username *string
		clearCreds := protocolFamilyChanged
		var hostKey nullable.Nullable[adminapi.SshHostKeyUpdate]
		if b.Remote != nil {
			if r == nil {
				r = &remoteOptions{}
			}
			creds := b.Remote.Credentials
			patch := *b.Remote
			patch.Credentials = nil
			// The host key is applied by sshHostKeyChange, not merged.
			hostKey = patch.SshHostKey
			patch.SshHostKey.SetUnspecified()
			if err := mergeJSON(r, patch); err != nil {
				return err
			}
			if creds != nil {
				if r.Credentials == nil {
					r.Credentials = &remoteCredentials{Mode: "prompt"}
				}
				if creds.Mode != nil {
					r.Credentials.Mode = string(*creds.Mode)
				}
				// null clears the username (RFC 7396, issue #190); the
				// remote options are authoritative for it, see
				// ApplicationCredentials.
				if creds.Username.IsSpecified() {
					r.Credentials.Username = mergepatch.Get(creds.Username)
					username = ptr(deref(r.Credentials.Username))
				}
				sec = secrets{creds.Password, creds.PrivateKeyPem, creds.PrivateKeyPassphrase}
			}
			if r.Credentials != nil && r.Credentials.Mode != "stored" {
				if sec.any() {
					return fieldError("/remote/credentials/mode", "secrets are only accepted with mode stored")
				}
				clearCreds = true
			}
		}
		if !isHTTP(next.Protocol) && next.Protocol != "rdp" && r != nil {
			r.RDP = nil
		}
		keyCleared, err := sshHostKeyChange(cur, &next, r, hostKey)
		if err != nil {
			return err
		}
		applyDefaults(&next, h, r)
		// A target change drops the stored secrets unless the request
		// supplies them again, so that credentials meant for one host are
		// never sent to another (ADR-0023).
		credsDropped := false
		if (next.TargetHost != cur.TargetHost || next.TargetPort != cur.TargetPort) && cur.CredentialsSealed != nil {
			next.CredentialsSealed, next.PasswordSet, next.PrivateKeySet = nil, false, false
			credsDropped = true
			if username == nil && r != nil && r.Credentials != nil {
				username = r.Credentials.Username
			}
		}
		if err := s.sealCredentials(ctx, &next, sec, username, clearCreds); err != nil {
			return err
		}
		stored, err := store.UpdateApplication(ctx, tx, next)
		if err != nil {
			return err
		}
		if out, err = s.applicationToAPI(stored); err != nil {
			return err
		}
		if revokesGrants(cur, stored) {
			if err := store.QueueRevocation(ctx, tx, cur.ID, edgev1.RevocationReason_REVOCATION_REASON_APPLICATION_CHANGED); err != nil {
				return err
			}
			queued = true
		}
		rev, err := store.BumpRevision(ctx, tx, "application updated")
		if err != nil {
			return err
		}
		// A pin reset keeps the revision it was published with: a host
		// key report from an older configuration may name the target from
		// before the reset (ADR-0050 decision 12).
		if next.ResetSSHHostKey {
			if err := store.SetSSHHostKeyResetRevision(ctx, tx, stored.ID, rev); err != nil {
				return err
			}
		}
		extra := map[string]any{"etag_before": ETag(cur.Version), "etag_after": ETag(stored.Version)}
		if credsDropped && !stored.PasswordSet && !stored.PrivateKeySet {
			extra["credentials_cleared"] = "target_changed"
		}
		if keyCleared {
			extra["ssh_host_key_cleared"] = "target_changed"
		}
		if names := sec.names(); len(names) > 0 {
			extra["secrets_set"] = names
		}
		ev, err := adminaudit.New(ctx, adminaudit.ActionUpdate, appTarget(stored, deref(out.Hostname)), before, out, extra)
		if err != nil {
			return err
		}
		return adminaudit.Append(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	if queued {
		s.revocationQueued()
	}
	return adminapi.UpdateApplication200JSONResponse{Body: out, Headers: adminapi.UpdateApplication200ResponseHeaders{ETag: out.Etag}}, nil
}

// sshHostKeyChange applies `remote.ssh_host_key` of a PATCH and the pin
// resets of ADR-0050 to next and its remote options r (decisions 7 and
// 9): null clears the pinned key, an object replaces it with source
// admin, and a change of the target host or port or of the protocol
// clears it unless the same request sets one. Each of these records a pin
// reset, so a report from a stream that started before cannot pin
// (decision 5). It reports whether a target or protocol change cleared a
// key that no new key replaced.
func sshHostKeyChange(cur store.Application, next *store.Application, r *remoteOptions, update nullable.Nullable[adminapi.SshHostKeyUpdate]) (bool, error) {
	if update.IsSpecified() && next.Protocol != "ssh" {
		return false, fieldError("/remote/ssh_host_key", "only allowed for protocol ssh")
	}
	targetChanged := next.TargetHost != cur.TargetHost || next.TargetPort != cur.TargetPort || next.Protocol != cur.Protocol
	hadKey := false
	if r != nil {
		_, _, ok, err := hostkeys.ParsePinnedKey(r.SSHHostKey)
		if err != nil {
			return false, fmt.Errorf("stored ssh_host_key: %w", err)
		}
		hadKey = ok
	}
	switch {
	case update.IsSpecified() && update.IsNull():
		r.SSHHostKey = nil
		next.ResetSSHHostKey = true
		return false, nil
	case update.IsSpecified():
		u := update.MustGet()
		k, err := hostkey.Parse(u.PublicKey)
		if err != nil {
			return false, fieldError("/remote/ssh_host_key/public_key", err.Error())
		}
		raw, err := json.Marshal(hostkeys.NewPinnedKey(k, u.PublicKey, hostkeys.SourceAdmin, time.Now()))
		if err != nil {
			return false, err
		}
		r.SSHHostKey = raw
		next.ResetSSHHostKey = true
		return false, nil
	case targetChanged:
		if r != nil {
			r.SSHHostKey = nil
		}
		next.ResetSSHHostKey = true
		return hadKey, nil
	}
	return false, nil
}

// mergeJSON applies the fields present in patch onto dst (both JSON
// objects of the same shape). Nested objects are merged recursively, so a
// merge patch keeps the properties it omits (RFC 7396). A null member
// stays null in the merged object, so decoding it into dst clears the
// pointer field (issue #190); dst keeps the fields the merged object lacks.
func mergeJSON(dst, patch any) error {
	var base, p map[string]any
	if err := convert(dst, &base); err != nil {
		return err
	}
	if base == nil {
		base = map[string]any{}
	}
	if err := convert(patch, &p); err != nil {
		return err
	}
	merged := mergeMaps(base, p)
	return convert(merged, dst)
}

func mergeMaps(base, patch map[string]any) map[string]any {
	for k, v := range patch {
		pm, isMap := v.(map[string]any)
		bm, baseIsMap := base[k].(map[string]any)
		if isMap && baseIsMap {
			base[k] = mergeMaps(bm, pm)
			continue
		}
		base[k] = v
	}
	return base
}

// DeleteApplication implements DELETE /applications/{id}.
func (s *Server) DeleteApplication(ctx context.Context, req adminapi.DeleteApplicationRequestObject) (adminapi.DeleteApplicationResponseObject, error) {
	err := s.Store.Tx(ctx, func(tx pgx.Tx) error {
		cur, err := store.GetApplication(ctx, tx, req.Id.String(), true)
		if err != nil {
			return err
		}
		if err := checkIfMatch(req.Params.IfMatch, cur.Version); err != nil {
			return err
		}
		before, err := s.applicationToAPI(cur)
		if err != nil {
			return err
		}
		if err := store.DeleteApplication(ctx, tx, cur.ID); err != nil {
			return err
		}
		if err := store.QueueRevocation(ctx, tx, cur.ID, edgev1.RevocationReason_REVOCATION_REASON_APPLICATION_CHANGED); err != nil {
			return err
		}
		if _, err := store.BumpRevision(ctx, tx, "application deleted"); err != nil {
			return err
		}
		ev, err := adminaudit.New(ctx, adminaudit.ActionDelete, appTarget(cur, deref(before.Hostname)), before, nil, nil)
		if err != nil {
			return err
		}
		return adminaudit.Append(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	s.revocationQueued()
	return adminapi.DeleteApplication204Response{}, nil
}

// revokesGrants reports whether an update invalidates the access grants
// issued for the application: it was disabled, or its target or ray
// group changed (FR-POL-01). The grants are revoked through the
// application_revocations outbox (ADR-0024).
func revokesGrants(cur, next store.Application) bool {
	return (cur.Enabled && !next.Enabled) ||
		cur.TargetHost != next.TargetHost || cur.TargetPort != next.TargetPort ||
		cur.RayGroupID != next.RayGroupID || cur.Protocol != next.Protocol ||
		upstreamTrust(cur.HTTPOptions) != upstreamTrust(next.HTTPOptions)
}

// upstreamTrust is the part of the HTTP options that decides which upstream
// certificates a ray accepts (FR-ACC-07, FR-CRT-03). A change revokes the
// application's grants, so data planes drop the upstream connections they
// keep open and the next request connects under the new trust (section 7.5:
// an application change revokes immediately, FR-POL-07).
func upstreamTrust(opts []byte) string {
	var o struct {
		TLSVerify     *bool   `json:"tls_verify"`
		CABundlePEM   *string `json:"ca_bundle_pem"`
		TLSServerName *string `json:"tls_server_name"`
	}
	if len(opts) > 0 && json.Unmarshal(opts, &o) != nil {
		return string(opts)
	}
	b, _ := json.Marshal(o)
	return string(b)
}

// AssignApplicationPolicy implements PUT /applications/{id}/policy, the
// Policy Administrator's half of the section 5.9 split. It takes effect on
// data planes with the next configuration revision, and a changed
// assignment revokes the application's grants (FR-POL-07).
func (s *Server) AssignApplicationPolicy(ctx context.Context, req adminapi.AssignApplicationPolicyRequestObject) (adminapi.AssignApplicationPolicyResponseObject, error) {
	var out adminapi.Application
	queued := false
	err := s.Store.Tx(ctx, func(tx pgx.Tx) error {
		cur, err := store.GetApplication(ctx, tx, req.Id.String(), true)
		if err != nil {
			return err
		}
		if err := checkIfMatch(req.Params.IfMatch, cur.Version); err != nil {
			return err
		}
		before, err := s.applicationToAPI(cur)
		if err != nil {
			return err
		}
		next := cur
		next.PolicyID = nil
		if p := req.Body.PolicyId; p != nil {
			if !store.ValidID(p.String()) {
				return fieldError("/policy_id", "not a resource ID")
			}
			if err := s.checkPolicy(ctx, p.String()); err != nil {
				return err
			}
			next.PolicyID = ptr(p.String())
		}
		stored, err := store.UpdateApplication(ctx, tx, next)
		if err != nil {
			return err
		}
		if out, err = s.applicationToAPI(stored); err != nil {
			return err
		}
		// Another policy, or none, revokes the grants issued under the
		// previous one within the FR-POL-07 bound (section 7.5).
		if deref(cur.PolicyID) != deref(stored.PolicyID) {
			if err := store.QueueRevocation(ctx, tx, cur.ID, edgev1.RevocationReason_REVOCATION_REASON_POLICY_CHANGED); err != nil {
				return err
			}
			queued = true
		}
		if _, err := store.BumpRevision(ctx, tx, "application policy assigned"); err != nil {
			return err
		}
		ev, err := adminaudit.New(ctx, adminaudit.ActionUpdate, appTarget(stored, deref(out.Hostname)),
			map[string]any{"policy_id": before.PolicyId}, map[string]any{"policy_id": out.PolicyId},
			map[string]any{"etag_before": ETag(cur.Version), "etag_after": ETag(stored.Version)})
		if err != nil {
			return err
		}
		return adminaudit.Append(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	if queued {
		s.revocationQueued()
	}
	return adminapi.AssignApplicationPolicy200JSONResponse{Body: out, Headers: adminapi.AssignApplicationPolicy200ResponseHeaders{ETag: out.Etag}}, nil
}

// checkPolicy refuses an assignment to a policy that does not exist or is a
// sub-policy (section 5.3), when the policy store is plugged in.
func (s *Server) checkPolicy(ctx context.Context, id string) error {
	if s.Policies == nil {
		return nil
	}
	p, err := s.Policies.GetPolicy(ctx, id)
	if errors.Is(err, contracts.ErrNotFound) {
		return fieldError("/policy_id", "no such policy")
	}
	if err != nil {
		return err
	}
	if p.Kind != adminapi.PolicyKindPolicy {
		return fieldError("/policy_id", "a sub-policy cannot be assigned to an application")
	}
	return nil
}
