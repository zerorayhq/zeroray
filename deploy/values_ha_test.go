package deploy_test

import (
	"path/filepath"
	"testing"
)

// TestValuesHAThreeNodes_NFR_HA_01_NFR_HA_03: values-ha.yaml on top of a
// values file (here values-k3d.yaml) gives three data plane replicas behind
// one per node (topologySpreadConstraints), a LoadBalancer Service with externalTrafficPolicy Local and a
// PodDisruptionBudget of two, and a three-instance CloudNativePG cluster
// instead of the bundled PostgreSQL (issue #262).
func TestValuesHAThreeNodes_NFR_HA_01_NFR_HA_03(t *testing.T) {
	objs := renderK3d(t, "-f", filepath.Join(repoRoot(t), "deploy/helm/zeroray/values-ha.yaml"))
	d := find(t, objs, "Deployment", dpNS, "zeroray-dataplane")
	if got := val(d, "spec", "replicas"); got != "3" {
		t.Errorf("data plane replicas = %s, want 3", got)
	}
	tsc := list(podSpec(d), "topologySpreadConstraints")
	if len(tsc) != 1 || str(tsc[0], "topologyKey") != "kubernetes.io/hostname" ||
		str(tsc[0], "whenUnsatisfiable") != "DoNotSchedule" || val(tsc[0], "maxSkew") != "1" ||
		str(tsc[0], "labelSelector", "matchLabels", "app.kubernetes.io/component") != "dataplane" {
		t.Errorf("data plane topologySpreadConstraints = %v, want one replica per node (maxSkew 1 over hostnames, DoNotSchedule)", tsc)
	}
	svc := find(t, objs, "Service", dpNS, "zeroray-dataplane")
	if got := str(svc, "spec", "type"); got != "LoadBalancer" {
		t.Errorf("data plane Service type = %q, want LoadBalancer", got)
	}
	if got := str(svc, "spec", "externalTrafficPolicy"); got != "Local" {
		t.Errorf("data plane externalTrafficPolicy = %q, want Local", got)
	}
	pdb := find(t, objs, "PodDisruptionBudget", dpNS, "zeroray-dataplane")
	if got := val(pdb, "spec", "minAvailable"); got != "2" {
		t.Errorf("data plane PodDisruptionBudget minAvailable = %s, want 2", got)
	}
	cl := find(t, objs, "Cluster", cpNS, "zeroray-pg")
	if got := val(cl, "spec", "instances"); got != "3" {
		t.Errorf("CloudNativePG instances = %s, want 3", got)
	}
	if hasObject(objs, "StatefulSet", cpNS, "zeroray-postgresql") {
		t.Error("the bundled PostgreSQL is still rendered")
	}
}
