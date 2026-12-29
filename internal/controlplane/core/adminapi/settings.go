package adminapi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/adminaudit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// Default recording notice texts (FR-REC-02, FR-UI-01).
const (
	defaultNoticeEN = "This session is recorded. The recording is stored securely and may be reviewed by authorized auditors."
	defaultNoticeDE = "Diese Sitzung wird aufgezeichnet. Die Aufzeichnung wird sicher gespeichert und kann von berechtigten Prüfern eingesehen werden."
)

// DefaultSettings returns the documented defaults of admin.yaml.
func DefaultSettings() adminapi.Settings {
	var s adminapi.Settings
	s.Session.IdleTimeoutSeconds = ptr(1800)
	s.Session.AbsoluteLifetimeSeconds = ptr(36000)
	s.Recording.DefaultRetentionDays = ptr(90)
	s.Recording.Notice = &struct {
		De string `json:"de"`
		En string `json:"en"`
	}{De: defaultNoticeDE, En: defaultNoticeEN}
	s.Audit.RetentionDays = ptr(400)
	s.Policy.WebhookPendingTimeoutSeconds = ptr(10)
	s.Policy.AccessRequestPendingTimeoutSeconds = ptr(86400) // priority L, ADR-0069
	s.BreakGlass.Enabled = ptr(false)
	return s
}

// settingsDoc is the stored settings value: the Admin API representation
// without the read-only members.
func settingsDoc(s adminapi.Settings) ([]byte, error) {
	s.BaseDomain, s.Etag, s.UpdatedAt = nil, nil, nil
	return json.Marshal(s)
}

func (s *Server) settingsToAPI(row store.SettingsRow) (adminapi.Settings, error) {
	out := DefaultSettings()
	if err := json.Unmarshal(row.Value, &out); err != nil {
		return out, err
	}
	if s.BaseDomain != "" {
		out.BaseDomain = ptr(s.BaseDomain)
	}
	out.Etag = ptr(ETag(row.Version))
	out.UpdatedAt = ptr(row.UpdatedAt.UTC())
	return out, nil
}

// loadSettings returns the stored settings, inserting the defaults on
// first use so the ETag is stable.
func (s *Server) loadSettings(ctx context.Context, q store.Querier, forUpdate bool) (store.SettingsRow, error) {
	row, err := store.GetSettings(ctx, q, store.SettingsKey, forUpdate)
	if errors.Is(err, store.ErrNotFound) {
		def, err := settingsDoc(DefaultSettings())
		if err != nil {
			return row, err
		}
		return store.EnsureSettings(ctx, q, store.SettingsKey, def)
	}
	return row, err
}

// GetSettingsValue returns the current settings.
func (s *Server) GetSettingsValue(ctx context.Context) (adminapi.Settings, error) {
	row, err := s.loadSettings(ctx, s.Store.Pool, false)
	if err != nil {
		return adminapi.Settings{}, err
	}
	return s.settingsToAPI(row)
}

// GetSettings implements GET /settings.
func (s *Server) GetSettings(ctx context.Context, _ adminapi.GetSettingsRequestObject) (adminapi.GetSettingsResponseObject, error) {
	out, err := s.GetSettingsValue(ctx)
	if err != nil {
		return nil, err
	}
	return adminapi.GetSettings200JSONResponse{Body: out, Headers: adminapi.GetSettings200ResponseHeaders{ETag: out.Etag}}, nil
}

// UpdateSettings implements PATCH /settings (JSON merge patch).
func (s *Server) UpdateSettings(ctx context.Context, req adminapi.UpdateSettingsRequestObject) (adminapi.UpdateSettingsResponseObject, error) {
	var out adminapi.Settings
	err := s.Store.Tx(ctx, func(tx pgx.Tx) error {
		cur, err := s.loadSettings(ctx, tx, true)
		if err != nil {
			return err
		}
		if err := checkIfMatch(req.Params.IfMatch, cur.Version); err != nil {
			return err
		}
		before, err := s.settingsToAPI(cur)
		if err != nil {
			return err
		}
		// A separate copy: merging into a shallow copy of before would write
		// through its pointer members and so record the new values as the
		// before of the audit event (FR-AUD-02).
		next, err := s.settingsToAPI(cur)
		if err != nil {
			return err
		}
		if err := mergeJSON(&next, req.Body); err != nil {
			return err
		}
		if err := s.validateApproverIdP(ctx, req.Body); err != nil {
			return err
		}
		if t := next.UpstreamTrust; t != nil && t.CaBundlePem != nil {
			if err := validateCABundle(*t.CaBundlePem); err != nil {
				return fieldError("/upstream_trust/ca_bundle_pem", err.Error())
			}
		}
		doc, err := settingsDoc(next)
		if err != nil {
			return err
		}
		row, err := store.PutSettings(ctx, tx, store.SettingsKey, doc)
		if err != nil {
			return err
		}
		if out, err = s.settingsToAPI(row); err != nil {
			return err
		}
		if _, err := store.BumpRevision(ctx, tx, "settings updated"); err != nil {
			return err
		}
		ev, err := adminaudit.New(ctx, adminaudit.ActionUpdate,
			adminaudit.Target{Type: "setting", ID: store.SettingsKey, Name: "System settings"}, before, out,
			map[string]any{"etag_before": ETag(cur.Version), "etag_after": ETag(row.Version)})
		if err != nil {
			return err
		}
		return adminaudit.Append(ctx, tx, ev)
	})
	// Also after a failed commit, whose outcome may be unknown.
	s.settings().invalidate()
	if err != nil {
		return nil, err
	}
	return adminapi.UpdateSettings200JSONResponse{Body: out, Headers: adminapi.UpdateSettings200ResponseHeaders{ETag: out.Etag}}, nil
}

// validateApproverIdP checks that a patch setting
// policy.access_approver_idp_id names an existing identity provider
// (FR-ADM-05, ADR-0069 decision 5, amendment #147). Only existence is
// checked: a disabled provider or one without admin_client is accepted and
// makes every decision fail closed. Null (clear) and an absent field need
// no check.
func (s *Server) validateApproverIdP(ctx context.Context, patch *adminapi.SettingsUpdate) error {
	if patch == nil || patch.Policy == nil || !patch.Policy.AccessApproverIdpId.IsSpecified() || patch.Policy.AccessApproverIdpId.IsNull() {
		return nil
	}
	id, err := patch.Policy.AccessApproverIdpId.Get()
	if err != nil {
		return err
	}
	if s.Identities == nil {
		return nil
	}
	if _, err := s.Identities.GetIdentityProvider(ctx, id.String()); errors.Is(err, contracts.ErrNotFound) {
		return fieldError("/policy/access_approver_idp_id", "No identity provider has this ID.")
	} else if err != nil {
		return err
	}
	return nil
}

// validateCABundle accepts an empty bundle or one or more PEM CERTIFICATE
// blocks of parseable CA certificates and nothing else, so a bad bundle
// cannot break the configuration build.
func validateCABundle(bundle string) error {
	rest := []byte(strings.TrimSpace(bundle))
	for len(rest) > 0 {
		blk, r := pem.Decode(rest)
		if blk == nil {
			return errors.New("not a PEM certificate bundle")
		}
		if blk.Type != "CERTIFICATE" {
			return fmt.Errorf("unexpected PEM block %q", blk.Type)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return fmt.Errorf("unparseable certificate: %w", err)
		}
		if !c.IsCA {
			return fmt.Errorf("certificate %q is not a CA certificate", c.Subject.String())
		}
		rest = []byte(strings.TrimSpace(string(r)))
	}
	return nil
}
