package edge_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/known/timestamppb"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
)

var idPeAcmeIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

func acmeChallenge(host, token, keyAuth string, expires time.Time) *edgev1.AcmeChallenge {
	c := &edgev1.AcmeChallenge{Host: host, Token: token, Type: edgev1.AcmeChallengeType_ACME_CHALLENGE_TYPE_TLS_ALPN_01,
		KeyAuthorization: keyAuth}
	if !expires.IsZero() {
		c.ExpiresAt = timestamppb.New(expires)
	}
	return c
}

// pushChanges sends a delta at the next revision and waits until it runs.
func (h *harness) pushChanges(changes ...*edgev1.ConfigChange) {
	h.t.Helper()
	rev := h.edge.Store().Revision() + 1
	h.config <- &edgev1.WatchConfigResponse{Revision: rev, Update: &edgev1.WatchConfigResponse_Delta{Delta: &edgev1.ConfigDelta{Changes: changes}}}
	waitFor(h.t, 5*time.Second, func() bool { return h.edge.Store().Revision() == rev })
}

func upsertChallenge(c *edgev1.AcmeChallenge) *edgev1.ConfigChange {
	return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_UpsertAcmeChallenge{UpsertAcmeChallenge: c}}
}

// validation dials the public listener as an ACME server validating
// TLS-ALPN-01 does (RFC 8737 section 3): SNI host, ALPN acme-tls/1 only,
// no certificate verification. maxVersion 0 allows TLS 1.3.
func (h *harness) validation(host string, alpn []string, maxVersion uint16) (tls.ConnectionState, error) {
	h.t.Helper()
	c, err := tls.Dial("tcp", h.addr, &tls.Config{ServerName: host, NextProtos: alpn, MinVersion: tls.VersionTLS12,
		MaxVersion: maxVersion, InsecureSkipVerify: true}) // #nosec G402 -- the validation certificate is self-signed by design.
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer func() { _ = c.Close() }()
	st := c.ConnectionState()
	if st.NegotiatedProtocol == edge.ALPNACME {
		// The edge closes the connection after the handshake.
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, rerr := c.Read(make([]byte, 1)); n != 0 || !errors.Is(rerr, io.EOF) {
			h.t.Errorf("validation connection for %s not closed after the handshake: %d bytes, %v", host, n, rerr)
		}
	}
	return st, nil
}

// checkValidationCert checks the RFC 8737 validation certificate: exactly
// one dNSName equal to host and the critical id-pe-acmeIdentifier
// extension with the DER OCTET STRING of SHA-256(keyAuth).
func checkValidationCert(t *testing.T, st tls.ConnectionState, host, keyAuth string) {
	t.Helper()
	if st.NegotiatedProtocol != edge.ALPNACME {
		t.Fatalf("%s: negotiated %q, want %s", host, st.NegotiatedProtocol, edge.ALPNACME)
	}
	if len(st.PeerCertificates) != 1 {
		t.Fatalf("%s: %d certificates", host, len(st.PeerCertificates))
	}
	leaf := st.PeerCertificates[0]
	if !slices.Equal(leaf.DNSNames, []string{host}) || len(leaf.IPAddresses) != 0 {
		t.Fatalf("%s: SAN %v %v", host, leaf.DNSNames, leaf.IPAddresses)
	}
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		t.Fatalf("%s: not self-signed: %v", host, err)
	}
	sum := sha256.Sum256([]byte(keyAuth))
	want, _ := asn1.Marshal(sum[:])
	found := false
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(idPeAcmeIdentifier) {
			found = true
			if !ext.Critical || !bytes.Equal(ext.Value, want) {
				t.Fatalf("%s: acmeIdentifier critical=%v value %x, want %x", host, ext.Critical, ext.Value, want)
			}
		}
	}
	if !found {
		t.Fatalf("%s: no acmeIdentifier extension", host)
	}
}

// servedByCA reports whether a normal handshake for host presents a
// certificate of the harness CA (the configured server certificate).
func (h *harness) servedByCA(st tls.ConnectionState, host string) bool {
	if len(st.PeerCertificates) == 0 {
		return false
	}
	_, err := st.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: h.ca.Pool, DNSName: host})
	return err == nil
}

// TestACMETLSALPN01Responder covers FR-CRT-01 (ACME source) on the data
// plane side of ADR-0053: a pending TLS-ALPN-01 challenge from the
// configuration is answered on the public listener before SNI routing,
// for an application host and for the tunnel host (which otherwise asks
// for a client certificate), with TLS 1.2 and 1.3, and the connection
// ends after the handshake.
func TestACMETLSALPN01Responder(t *testing.T) {
	h := newHarness(t)
	if req := h.watchReq.Load(); req == nil || !slices.Contains(req.GetCapabilities(), edge.CapabilityAcmeChallenges) {
		t.Fatalf("WatchConfigRequest capabilities %v, want %s", req.GetCapabilities(), edge.CapabilityAcmeChallenges)
	}
	exp := time.Now().Add(time.Hour)
	tunnelHost := "tunnel." + baseDomain
	h.pushChanges(upsertChallenge(acmeChallenge(crmHost, "tok-crm", "tok-crm.thumb", exp)),
		upsertChallenge(acmeChallenge(tunnelHost, "tok-tun", "tok-tun.thumb", exp)))
	for _, v := range []uint16{tls.VersionTLS12, 0} {
		st, err := h.validation(crmHost, []string{edge.ALPNACME}, v)
		if err != nil {
			t.Fatalf("validation of %s (max version %x): %v", crmHost, v, err)
		}
		checkValidationCert(t, st, crmHost, "tok-crm.thumb")
	}
	st, err := h.validation(tunnelHost, []string{edge.ALPNACME}, 0)
	if err != nil {
		t.Fatalf("validation of %s: %v", tunnelHost, err)
	}
	checkValidationCert(t, st, tunnelHost, "tok-tun.thumb")
	// SNI is matched case-insensitively.
	st, err = h.validation("CRM.Example.Test", []string{edge.ALPNACME}, 0)
	if err != nil {
		t.Fatal(err)
	}
	checkValidationCert(t, st, crmHost, "tok-crm.thumb")
}

// TestACMETLSALPN01DoesNotInterfere covers the security rules of ADR-0053
// decision 4 (FR-CRT-01, NFR-SEC-01): normal TLS to a host with a pending
// challenge is unchanged, other ALPN lists are routed as usual, and hosts
// without an unexpired challenge (including a child of a challenged host)
// never get a validation certificate.
func TestACMETLSALPN01DoesNotInterfere(t *testing.T) {
	h := newHarness(t)
	now := time.Now()
	h.pushChanges(
		upsertChallenge(acmeChallenge(crmHost, "tok-crm", "tok-crm.thumb", now.Add(time.Hour))),
		upsertChallenge(acmeChallenge(wikiHost, "tok-old", "tok-old.thumb", now.Add(-time.Minute))),
		upsertChallenge(acmeChallenge(portalHost, "tok-unset", "tok-unset.thumb", time.Time{})),
	)
	// Browsers to the challenged host still get the configured certificate.
	for _, alpn := range [][]string{{"h2", "http/1.1"}, {"http/1.1"}, {edge.ALPNACME, "http/1.1"}, nil} {
		st, err := h.validation(crmHost, alpn, 0)
		if err != nil {
			t.Fatalf("ALPN %v: %v", alpn, err)
		}
		if st.NegotiatedProtocol == edge.ALPNACME || !h.servedByCA(st, crmHost) {
			t.Fatalf("ALPN %v: negotiated %q, served by CA %v", alpn, st.NegotiatedProtocol, h.servedByCA(st, crmHost))
		}
	}
	resp, err := h.client(true).Get("https://" + portalHost + "/")
	if err == nil {
		_ = resp.Body.Close()
	} else {
		t.Fatalf("HTTPS next to a pending challenge: %v", err)
	}
	// No challenge, an expired one, one without expires_at, a child name:
	// acme-tls/1 alone is refused or served the normal certificate.
	for _, host := range []string{wikiHost, portalHost, "a." + crmHost, "other.example.test"} {
		st, err := h.validation(host, []string{edge.ALPNACME}, 0)
		if err == nil && st.NegotiatedProtocol == edge.ALPNACME {
			t.Fatalf("%s: validation certificate served without an unexpired challenge", host)
		}
	}
}

// TestACMETLSALPN01Selection covers the selection rules of IF-2
// AcmeChallenge (ADR-0053 decision 4, FR-CRT-01): among several challenges
// for one host the latest expires_at wins, then the greatest token; a
// delete stops the answer.
func TestACMETLSALPN01Selection(t *testing.T) {
	h := newHarness(t)
	now := time.Now()
	h.pushChanges(
		upsertChallenge(acmeChallenge(crmHost, "a", "a.thumb", now.Add(2*time.Hour))),
		upsertChallenge(acmeChallenge(crmHost, "b", "b.thumb", now.Add(time.Hour))),
		upsertChallenge(acmeChallenge(crmHost, "c", "c.thumb", now.Add(2*time.Hour))),
	)
	st, err := h.validation(crmHost, []string{edge.ALPNACME}, 0)
	if err != nil {
		t.Fatal(err)
	}
	checkValidationCert(t, st, crmHost, "c.thumb")
	del := func(token string) *edgev1.ConfigChange {
		return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_DeleteAcmeChallenge{DeleteAcmeChallenge: &edgev1.AcmeChallengeKey{Host: crmHost, Token: token}}}
	}
	h.pushChanges(del("c"))
	if st, err = h.validation(crmHost, []string{edge.ALPNACME}, 0); err != nil {
		t.Fatal(err)
	}
	checkValidationCert(t, st, crmHost, "a.thumb")
	h.pushChanges(del("a"), del("b"))
	if st, err := h.validation(crmHost, []string{edge.ALPNACME}, 0); err == nil && st.NegotiatedProtocol == edge.ALPNACME {
		t.Fatal("validation certificate served after every challenge was deleted")
	}
}

// TestUnknownConfigChangeSkipped covers ADR-0053 decision 6: a delta with
// a change type this build does not know is applied without it, instead
// of rejecting the delta and resubscribing.
func TestUnknownConfigChangeSkipped(t *testing.T) {
	h := newHarness(t)
	unknown := &edgev1.ConfigChange{}
	unknown.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, 999, protowire.BytesType), []byte("future")))
	h.pushChanges(unknown, upsertChallenge(acmeChallenge(crmHost, "t", "t.thumb", time.Now().Add(time.Hour))))
	cfg := h.edge.Store().Load()
	if cfg.SkippedChanges != 1 || len(cfg.Snapshot.GetAcmeChallenges()) != 1 {
		t.Fatalf("skipped %d, challenges %d", cfg.SkippedChanges, len(cfg.Snapshot.GetAcmeChallenges()))
	}
}
