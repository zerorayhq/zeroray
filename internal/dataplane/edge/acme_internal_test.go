package edge

import (
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestACMEChallengeBounds covers the bounds of the TLS-ALPN-01 responder
// (ADR-0076, NFR-SEC-01): a configuration holds at most maxAcmeChallenges
// challenges, challenges of other types are ignored, and at most
// maxAcmeCerts validation certificates stay in memory.
func TestACMEChallengeBounds(t *testing.T) {
	exp := timestamppb.New(time.Now().Add(time.Hour))
	var list []*edgev1.AcmeChallenge
	for i := range maxAcmeChallenges + 5 {
		list = append(list, &edgev1.AcmeChallenge{Host: fmt.Sprintf("h%d.example.test", i), Token: "t", KeyAuthorization: "t.k",
			Type: edgev1.AcmeChallengeType_ACME_CHALLENGE_TYPE_TLS_ALPN_01, ExpiresAt: exp})
	}
	list[0].Type = edgev1.AcmeChallengeType_ACME_CHALLENGE_TYPE_UNSPECIFIED
	list[1].Host = "*.example.test"
	m, skipped := buildAcmeChallenges(list)
	if len(m) != maxAcmeChallenges-2 || len(skipped) != 2 {
		t.Fatalf("%d challenges kept, %d skipped", len(m), len(skipped))
	}
	if m["h0.example.test"] != nil || m["*.example.test"] != nil {
		t.Fatal("unspecified type or wildcard host kept")
	}

	var certs acmeCerts
	now := time.Now()
	hot := &acmeChallenge{host: "hot.example.test", token: "t", keyAuthorization: "t.k", expiresAt: now.Add(time.Hour)}
	hotCert, err := certs.get(hot, now)
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxAcmeCerts + 3 {
		ch := &acmeChallenge{host: fmt.Sprintf("h%d.example.test", i), token: "t", keyAuthorization: "t.k", expiresAt: now.Add(time.Hour)}
		c1, err := certs.get(ch, now)
		if err != nil {
			t.Fatal(err)
		}
		if c2, _ := certs.get(ch, now); c2 != c1 {
			t.Fatal("validation certificate not reused")
		}
		if len(certs.m) > maxAcmeCerts {
			t.Fatalf("%d validation certificates kept", len(certs.m))
		}
		// The host in use stays; the least recently used ones go.
		if c, _ := certs.get(hot, now); c != hotCert {
			t.Fatal("recently used validation certificate evicted")
		}
	}
	if certs.m["h0.example.test"] != nil {
		t.Fatal("least recently used validation certificate kept")
	}
	// A new key authorization for a host replaces its entry.
	n := len(certs.m)
	newer := *hot
	newer.keyAuthorization = "t2.k"
	if c, _ := certs.get(&newer, now); c == hotCert || len(certs.m) != n {
		t.Fatalf("new key authorization: same certificate or %d entries", len(certs.m))
	}
}
