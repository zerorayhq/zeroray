package edge

import (
	"testing"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestCheckGrantCtxClaim covers IF-5 access-grant.md section 2.1 and
// section 7.5: the data plane uses a grant only for the client context its
// ctx claim was computed from. Another client IP or user agent, or a
// request without a valid client IP, is refused; the canonical forms of
// section 2.1 (IPv4-mapped IPv6, surrounding blanks in the user agent)
// still match.
func TestCheckGrantCtxClaim(t *testing.T) {
	f := newDegradedFixture(t)
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "test"}
	g := f.decision(degradedApp.GetApplicationId(), rc).GetGrant()
	for _, tc := range []struct {
		name string
		rc   *edgev1.RequestContext
		ok   bool
	}{
		{"same context", rc, true},
		{"canonical forms", &edgev1.RequestContext{ClientIp: "::ffff:198.51.100.7", UserAgent: " test\t"}, true},
		{"other client IP", &edgev1.RequestContext{ClientIp: "198.51.100.8", UserAgent: "test"}, false},
		{"other user agent", &edgev1.RequestContext{ClientIp: "198.51.100.7", UserAgent: "other"}, false},
		{"invalid client IP", &edgev1.RequestContext{ClientIp: "not-an-ip", UserAgent: "test"}, false},
		{"no context", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.pep.checkGrant(g, degradedApp, f.sess, contextHash(tc.rc))
			if (err == nil) != tc.ok {
				t.Fatalf("checkGrant error %v, want ok=%v", err, tc.ok)
			}
		})
	}
}
