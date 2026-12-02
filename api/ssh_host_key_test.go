package api

import (
	"encoding/json"
	"strings"
	"testing"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// TestApplicationUpdateSshHostKeyTriState covers ADR-0050 decision 5 and
// FR-ACC-06: a Go client that sets other remote options never sends
// `ssh_host_key`, so it cannot clear a pin by accident, while an explicit
// null (clear) and an object (replace) survive a round trip.
func TestApplicationUpdateSshHostKeyTriState(t *testing.T) {
	cases := []struct {
		name, in, want string
		absent         bool
	}{
		{name: "absent", in: `{"remote":{"clipboard":true}}`, absent: true},
		{name: "null clears", in: `{"remote":{"ssh_host_key":null}}`, want: `"ssh_host_key":null`},
		{name: "object replaces", in: `{"remote":{"ssh_host_key":{"public_key":"ssh-ed25519 AAAA"}}}`,
			want: `"ssh_host_key":{"public_key":"ssh-ed25519 AAAA"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var u adminapi.ApplicationUpdate
			if err := json.Unmarshal([]byte(tc.in), &u); err != nil {
				t.Fatal(err)
			}
			out, err := json.Marshal(u)
			if err != nil {
				t.Fatal(err)
			}
			got := string(out)
			if tc.absent {
				if strings.Contains(got, "ssh_host_key") {
					t.Fatalf("unset ssh_host_key was sent: %s", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("got %s, want it to contain %s", got, tc.want)
			}
		})
	}
}
