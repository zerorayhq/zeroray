package sim

import (
	"sort"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
)

func timestamp(t time.Time) *timestamppb.Timestamp { return timestamppb.New(t) }

// snapshot is the data plane configuration of the current model, the way
// the control plane builds it (section 6.2): settings, applications with
// their routes, ray groups with their signed ray
// configuration, the server certificate, the trust bundle and the grant
// keys. Callers hold s.mu.
func (s *System) snapshot() *edgev1.WatchConfigResponse {
	snap := &edgev1.ConfigSnapshot{
		GeneratedAt: timestamppb.Now(),
		Settings: &edgev1.EdgeSettings{
			BaseDomain: AppDomain, PortalHostname: PortalHost, TunnelHostname: TunnelHost,
			DegradedModeMax: durationpb.New(5 * time.Minute),
			RecordingNotice: map[string]string{"en": "This session is recorded.", "de": "Diese Sitzung wird aufgezeichnet."},
		},
		Routes: []*edgev1.Route{
			{Hostname: PortalHost, Kind: edgev1.RouteKind_ROUTE_KIND_PORTAL, CertificateId: serverCertID},
			{Hostname: TunnelHost, Kind: edgev1.RouteKind_ROUTE_KIND_TUNNEL, CertificateId: serverCertID},
		},
		ServerCertificates: []*edgev1.ServerCertificate{s.serverCertificate()},
		TrustBundle:        &edgev1.TrustBundle{ComponentCaCertificates: [][]byte{s.pki.CA.Cert.Raw}},
		GrantKeys:          &edgev1.GrantKeySet{Keys: []*commonv1.GrantKey{s.pki.GrantKey}},
	}
	byGroup := map[string][]*tunnelv1.RayApplication{}
	for _, app := range sortedApps(s.apps) {
		id, group := app.Id.String(), app.RayGroupId.String()
		identity := app.Http != nil && app.Http.IdentityHeaders != nil && *app.Http.IdentityHeaders
		snap.Applications = append(snap.Applications, &edgev1.Application{
			ApplicationId: id, Name: app.Name, Slug: app.Slug, RayGroupId: group, Enabled: app.Enabled,
			Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTP,
			Http: &edgev1.HttpOptions{
				ResponseHeaderTimeout: durationpb.New(10 * time.Second), IdleTimeout: durationpb.New(time.Minute),
				InjectIdentityHeaders: identity,
			},
		})
		snap.Routes = append(snap.Routes, &edgev1.Route{Hostname: app.Slug + "." + AppDomain,
			Kind: edgev1.RouteKind_ROUTE_KIND_APPLICATION, ApplicationId: id, CertificateId: serverCertID})
		byGroup[group] = append(byGroup[group], &tunnelv1.RayApplication{
			ApplicationId: id, Protocol: commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_HTTP,
			TargetHost: app.Target.Host, TargetPort: uint32(app.Target.Port), //nolint:gosec // ports are validated by the Admin API contract
		})
	}
	for _, g := range sortedGroups(s.groups) {
		id := g.Id.String()
		cg := &edgev1.RayGroup{RayGroupId: id, Name: g.Name,
			RayConfig: s.pki.Sign(s.t, s.pki.Config(s.revision, id, byGroup[id]...))}
		for _, c := range s.rays {
			if c.RayGroupId.String() == id {
				cg.Rays = append(cg.Rays, &edgev1.Ray{RayId: c.Id.String(), Name: c.Name,
					State: edgev1.RayState_RAY_STATE_ACTIVE})
			}
		}
		snap.RayGroups = append(snap.RayGroups, cg)
	}
	return &edgev1.WatchConfigResponse{Revision: s.revision, Update: &edgev1.WatchConfigResponse_Snapshot{Snapshot: snap}}
}

func sortedApps(m map[uuid.UUID]*adminapi.Application) []*adminapi.Application {
	out := make([]*adminapi.Application, 0, len(m))
	for _, a := range m {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id.String() < out[j].Id.String() })
	return out
}

func sortedGroups(m map[uuid.UUID]*adminapi.RayGroup) []*adminapi.RayGroup {
	out := make([]*adminapi.RayGroup, 0, len(m))
	for _, g := range m {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id.String() < out[j].Id.String() })
	return out
}
