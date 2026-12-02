package e2e

import (
	"context"
	"net/http"
	"testing"
	"time"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// TestFlowC_RayEnrollment runs flow C (section 4.5) end to end: a
// System Administrator creates a ray group and a one-time enrollment
// token, a ray starts with the token, enrolls, opens its tunnel and
// shows up online with a client certificate (FR-CON-02, enrollment part; the
// automatic rotation is not exercised here). Online state comes from the
// data plane's tunnel registry, so it shows that the edge accepted the
// issued certificate on the tunnel host and handed the tunnel to the
// tunnel server; a stopped ray goes offline. The token cannot be used
// a second time (section 8.4, rogue ray).
func TestFlowC_RayEnrollment(t *testing.T) {
	sys := newSystem(t)
	ctx := testContext(t)
	run := harness.RunID()

	c, err := harness.EnrollRay(ctx, sys, "e2e-flow-c-"+run)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)

	conn, err := harness.WaitRayOnline(ctx, sys, c.GroupID)
	if err != nil {
		t.Fatal(err)
	}
	if conn.RayGroupId == nil || *conn.RayGroupId != c.GroupID {
		t.Errorf("ray bound to group %v, want %s", conn.RayGroupId, c.GroupID)
	}
	// Online comes from the data plane's tunnel registry: the ray's
	// certificate was accepted by the edge on the tunnel host and its tunnel
	// is held by a data plane replica (section 4.5 step 5, IF-3).
	for _, tun := range *conn.Tunnels {
		if tun.DataplaneReplica == "" || time.Since(tun.ConnectedSince) > 10*time.Minute || time.Until(tun.ConnectedSince) > time.Minute {
			t.Errorf("tunnel %+v: want a data plane replica and a recent connection time", tun)
		}
	}
	if conn.Certificate.Serial == "" {
		t.Error("ray certificate without serial")
	}
	// Ray certificates last 30 days and renew at two thirds (IF-4).
	if left := time.Until(conn.Certificate.NotAfter); left < 25*24*time.Hour || left > 31*24*time.Hour {
		t.Errorf("ray certificate valid for %s, want about 30 days", left.Round(time.Hour))
	}

	t.Run("FR-CON-02 token is single use", func(t *testing.T) {
		res, err := sys.Admin().GetEnrollmentTokenWithResponse(ctx, c.TokenID)
		if err != nil {
			t.Fatal(err)
		}
		if res.JSON200 == nil {
			t.Fatalf("get enrollment token: status %d", res.StatusCode())
		}
		if s := res.JSON200.State; s == nil || *s != adminapi.EnrollmentTokenStateUsed {
			t.Errorf("token state %v, want used", s)
		}
		if u := res.JSON200.UsedBy; u == nil || *u != c.RayID {
			t.Errorf("token used by %v, want ray %s", u, c.RayID)
		}

		client, err := harness.EnrollClient(sys)
		if err != nil {
			t.Fatal(err)
		}
		req, _, err := harness.EnrollRequest(c.Token, "e2e-rogue-"+run)
		if err != nil {
			t.Fatal(err)
		}
		again, err := client.EnrollRayWithResponse(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if again.StatusCode() != http.StatusUnauthorized {
			t.Errorf("second enrollment with the same token: status %d, want 401", again.StatusCode())
		}
	})

	t.Run("FR-CON-02 stopped ray is reported offline", func(t *testing.T) {
		if s, ok := sys.(interface{ CanStopRay() bool }); ok && !s.CanStopRay() {
			t.Skip("no ray stop command configured")
		}
		c.Stop()
		err := harness.Eventually(ctx, sys.Timeout(), func(ctx context.Context) (bool, error) {
			res, err := sys.Admin().GetRayWithResponse(ctx, c.RayID)
			if err != nil || res.JSON200 == nil {
				return false, err
			}
			st := res.JSON200.State
			return st != nil && *st != adminapi.RayStateOnline && (res.JSON200.Tunnels == nil || len(*res.JSON200.Tunnels) == 0), nil
		})
		if err != nil {
			t.Errorf("ray still online after it stopped: %v", err)
		}
	})
}
