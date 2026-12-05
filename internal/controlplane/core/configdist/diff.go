package configdist

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// Diff returns the changes that turn the configuration a data plane holds
// (from) into to. Deletes come before upserts so a renamed route never
// collides; settings, trust bundle, grant keys and tunnel map are replaced
// whole.
func Diff(from, to *state) []*edgev1.ConfigChange {
	var out []*edgev1.ConfigChange
	a, b := from.snap, to.snap
	keyed(&out, a.GetApplications(), b.GetApplications(),
		func(x *edgev1.Application) string { return x.ApplicationId },
		func(id string) *edgev1.ConfigChange {
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_DeleteApplicationId{DeleteApplicationId: id}}
		},
		func(x *edgev1.Application) *edgev1.ConfigChange {
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_UpsertApplication{UpsertApplication: x}}
		})
	keyed(&out, a.GetRoutes(), b.GetRoutes(),
		func(x *edgev1.Route) string { return x.Hostname },
		func(h string) *edgev1.ConfigChange {
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_DeleteRouteHostname{DeleteRouteHostname: h}}
		},
		func(x *edgev1.Route) *edgev1.ConfigChange {
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_UpsertRoute{UpsertRoute: x}}
		})
	keyed(&out, a.GetRayGroups(), b.GetRayGroups(),
		func(x *edgev1.RayGroup) string { return x.RayGroupId },
		func(id string) *edgev1.ConfigChange {
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_DeleteRayGroupId{DeleteRayGroupId: id}}
		},
		func(x *edgev1.RayGroup) *edgev1.ConfigChange {
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_UpsertRayGroup{UpsertRayGroup: x}}
		})
	keyed(&out, a.GetServerCertificates(), b.GetServerCertificates(),
		func(x *edgev1.ServerCertificate) string { return x.CertificateId },
		func(id string) *edgev1.ConfigChange {
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_DeleteServerCertificateId{DeleteServerCertificateId: id}}
		},
		func(x *edgev1.ServerCertificate) *edgev1.ConfigChange {
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_UpsertServerCertificate{UpsertServerCertificate: x}}
		})
	keyed(&out, a.GetIdentityProviders(), b.GetIdentityProviders(),
		func(x *edgev1.IdentityProvider) string { return x.IdpId },
		func(id string) *edgev1.ConfigChange {
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_DeleteIdentityProviderId{DeleteIdentityProviderId: id}}
		},
		func(x *edgev1.IdentityProvider) *edgev1.ConfigChange {
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_UpsertIdentityProvider{UpsertIdentityProvider: x}}
		})
	keyed(&out, a.GetAcmeChallenges(), b.GetAcmeChallenges(), acmeChallengeKey,
		func(k string) *edgev1.ConfigChange {
			host, token, _ := strings.Cut(k, "/")
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_DeleteAcmeChallenge{
				DeleteAcmeChallenge: &edgev1.AcmeChallengeKey{Host: host, Token: token}}}
		},
		func(x *edgev1.AcmeChallenge) *edgev1.ConfigChange {
			return &edgev1.ConfigChange{Change: &edgev1.ConfigChange_UpsertAcmeChallenge{UpsertAcmeChallenge: x}}
		})
	if !proto.Equal(a.GetSettings(), b.GetSettings()) {
		out = append(out, &edgev1.ConfigChange{Change: &edgev1.ConfigChange_ReplaceSettings{ReplaceSettings: b.GetSettings()}})
	}
	if !proto.Equal(a.GetTrustBundle(), b.GetTrustBundle()) {
		out = append(out, &edgev1.ConfigChange{Change: &edgev1.ConfigChange_ReplaceTrustBundle{ReplaceTrustBundle: b.GetTrustBundle()}})
	}
	if !proto.Equal(a.GetGrantKeys(), b.GetGrantKeys()) {
		out = append(out, &edgev1.ConfigChange{Change: &edgev1.ConfigChange_ReplaceGrantKeys{ReplaceGrantKeys: b.GetGrantKeys()}})
	}
	if !proto.Equal(from.tunnelMap, to.tunnelMap) {
		out = append(out, &edgev1.ConfigChange{Change: &edgev1.ConfigChange_ReplaceTunnelMap{ReplaceTunnelMap: to.tunnelMap}})
	}
	return out
}

// keyed appends deletes for keys missing in b and upserts for new or
// changed items, in key order.
func keyed[T proto.Message](out *[]*edgev1.ConfigChange, a, b []T, key func(T) string, del func(string) *edgev1.ConfigChange, up func(T) *edgev1.ConfigChange) {
	old := make(map[string]T, len(a))
	for _, x := range a {
		old[key(x)] = x
	}
	seen := make(map[string]bool, len(b))
	var dels []string
	for _, x := range b {
		seen[key(x)] = true
	}
	for k := range old {
		if !seen[k] {
			dels = append(dels, k)
		}
	}
	sort.Strings(dels)
	for _, k := range dels {
		*out = append(*out, del(k))
	}
	for _, x := range b {
		if prev, ok := old[key(x)]; !ok || !proto.Equal(prev, x) {
			*out = append(*out, up(x))
		}
	}
}

// BuildTunnelMap builds the cluster-wide tunnel map from the stored
// reports of all data plane replicas (section 5.4, ADR-0017). since holds,
// per replica and ray, when the oldest open tunnel was established.
func BuildTunnelMap(ctx context.Context, pool *pgxpool.Pool) (tm *edgev1.TunnelMap, since map[string]time.Time, err error) {
	reports, gen, err := store.TunnelReports(ctx, pool)
	if err != nil {
		return nil, nil, err
	}
	tm = &edgev1.TunnelMap{Generation: gen}
	since = map[string]time.Time{}
	// Stale reports are removed by the cleanup job, which bumps the
	// generation, so that every change of the map has a new generation.
	for _, r := range reports {
		var rep edgev1.ReportTunnelsRequest
		if err := proto.Unmarshal(r.Report, &rep); err != nil {
			continue
		}
		tm.Replicas = append(tm.Replicas, &edgev1.DataPlaneReplica{ReplicaId: r.ReplicaID, PeerAddress: r.PeerAddress})
		byRay := map[string]*edgev1.TunnelMapEntry{}
		var order []string
		for _, t := range rep.Tunnels {
			if t.State == edgev1.TunnelState_TUNNEL_STATE_CLOSED || t.RayId == "" {
				continue
			}
			e, ok := byRay[t.RayId]
			if !ok {
				e = &edgev1.TunnelMapEntry{ReplicaId: r.ReplicaID, RayId: t.RayId, RayGroupId: t.RayGroupId}
				byRay[t.RayId] = e
				order = append(order, t.RayId)
			}
			e.TunnelCount++
			if t.ConnectedAt != nil {
				k := sinceKey(r.ReplicaID, t.RayId)
				if at := t.ConnectedAt.AsTime(); since[k].IsZero() || at.Before(since[k]) {
					since[k] = at
				}
			}
			e.OpenStreams = max(e.OpenStreams, t.OpenStreams)
			status := t.Status
			if t.State == edgev1.TunnelState_TUNNEL_STATE_DRAINING {
				status = commonv1.ComponentStatus_COMPONENT_STATUS_DRAINING
			}
			if e.Status == commonv1.ComponentStatus_COMPONENT_STATUS_UNSPECIFIED || status > e.Status {
				e.Status = status
			}
		}
		sort.Strings(order)
		for _, id := range order {
			tm.Entries = append(tm.Entries, byRay[id])
		}
	}
	return tm, since, nil
}

func sinceKey(replica, ray string) string { return replica + "/" + ray }
