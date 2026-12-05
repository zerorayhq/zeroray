package deploy_test

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/zerorayhq/zeroray/deploy/grafana"
)

func monitoringObjects(objs []object) []object {
	var out []object
	for _, o := range objs {
		if strings.HasPrefix(str(o, "apiVersion"), "monitoring.coreos.com/") ||
			(o.kind() == "ConfigMap" && o.name() == "zeroray-grafana-dashboards") {
			out = append(out, o)
		}
	}
	return out
}

// metricsOn are the values that open the observability listener, which the
// monitors scrape.
func metricsOn(extra ...string) []string {
	return append([]string{"--set", "metrics.enabled=true", "--set", "metrics.tls.selfSigned=true",
		"--set-json", `metrics.scrapeFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"monitoring"}}}]`}, extra...)
}

// TestChartGrafanaFilesIdentical_FR_MON_04: the chart's dashboards and
// rules are byte-identical to deploy/grafana (FR-MON-04, FR-MON-05). Run
// "cp deploy/grafana/zeroray-*.json deploy/grafana/zeroray-alerts.yaml
// deploy/helm/zeroray/files/grafana/" after changing them.
func TestChartGrafanaFilesIdentical_FR_MON_04(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "deploy/helm/zeroray/files/grafana")
	want := append(append([]string{}, grafana.Dashboards...), grafana.Rules)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(want) {
		t.Errorf("%s holds %d files, want exactly %v", dir, len(entries), want)
	}
	for _, name := range want {
		src, err := grafana.Files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		cp, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(src, cp) {
			t.Errorf("deploy/helm/zeroray/files/grafana/%s differs from deploy/grafana/%s", name, name)
		}
	}
}

// TestMonitoringOffByDefault_FR_MON_04: no monitoring resource renders with
// the default values, the k3d profile or an open observability listener.
func TestMonitoringOffByDefault_FR_MON_04(t *testing.T) {
	for name, objs := range map[string][]object{
		"k3d":              renderK3d(t),
		"k3d with metrics": renderK3d(t, metricsOn()...),
	} {
		for _, o := range monitoringObjects(objs) {
			t.Errorf("%s renders %s %s/%s without a monitoring switch", name, o.kind(), o.ns(), o.name())
		}
	}
}

// TestMonitoringSwitches_FR_MON_04: each resource has its own switch and
// renders alone (FR-MON-04).
func TestMonitoringSwitches_FR_MON_04(t *testing.T) {
	cases := map[string]struct {
		args []string
		want map[string]int // kind -> count
	}{
		"serviceMonitor": {metricsOn("--set", "monitoring.serviceMonitor.enabled=true"), map[string]int{"ServiceMonitor": 2}},
		"podMonitor":     {metricsOn("--set", "monitoring.podMonitor.enabled=true"), map[string]int{"PodMonitor": 2}},
		"prometheusRule": {[]string{"--set", "monitoring.prometheusRule.enabled=true"}, map[string]int{"PrometheusRule": 1}},
		"dashboards":     {[]string{"--set", "monitoring.grafanaDashboards.enabled=true"}, map[string]int{"ConfigMap": 1}},
	}
	for name, c := range cases {
		got := map[string]int{}
		for _, o := range monitoringObjects(renderK3d(t, c.args...)) {
			got[o.kind()]++
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: rendered %v, want %v", name, got, c.want)
		}
	}
}

// TestServiceAndPodMonitor_FR_MON_04: the monitors scrape the "metrics"
// port of each component over HTTPS, with the Service name as TLS server
// name and the listener certificate's issuer from its Secret.
func TestServiceAndPodMonitor_FR_MON_04(t *testing.T) {
	sm := renderK3d(t, metricsOn("--set", "monitoring.serviceMonitor.enabled=true",
		"--set", "monitoring.serviceMonitor.labels.release=kube-prometheus-stack", "--set", "monitoring.serviceMonitor.interval=15s")...)
	pm := renderK3d(t, metricsOn("--set", "monitoring.podMonitor.enabled=true")...)
	for _, c := range []struct{ ns, comp string }{{cpNS, "controlplane"}, {dpNS, "dataplane"}} {
		name := "zeroray-" + c.comp
		svcMon := find(t, sm, "ServiceMonitor", c.ns, name)
		if str(svcMon, "metadata", "labels", "release") != "kube-prometheus-stack" {
			t.Errorf("%s ServiceMonitor labels = %v", name, get(svcMon, "metadata", "labels"))
		}
		podMon := find(t, pm, "PodMonitor", c.ns, name)
		for kind, ep := range map[string]any{
			"ServiceMonitor": list(svcMon, "spec", "endpoints")[0],
			"PodMonitor":     list(podMon, "spec", "podMetricsEndpoints")[0],
		} {
			if str(ep, "port") != "metrics" || str(ep, "scheme") != "https" || str(ep, "path") != "/metrics" {
				t.Errorf("%s %s endpoint = %v", name, kind, ep)
			}
			if want := name + "-metrics." + c.ns + ".svc"; str(ep, "tlsConfig", "serverName") != want {
				t.Errorf("%s %s serverName = %q, want %q", name, kind, str(ep, "tlsConfig", "serverName"), want)
			}
			if str(ep, "tlsConfig", "ca", "secret", "name") != name+"-metrics-tls" || str(ep, "tlsConfig", "ca", "secret", "key") != "tls.crt" {
				t.Errorf("%s %s CA = %v, want tls.crt of the self-signed listener Secret", name, kind, get(ep, "tlsConfig", "ca"))
			}
		}
		if got := str(list(svcMon, "spec", "endpoints")[0], "interval"); got != "15s" {
			t.Errorf("%s ServiceMonitor interval = %q", name, got)
		}
		sel := get(svcMon, "spec", "selector", "matchLabels")
		if str(sel, "app.kubernetes.io/component") != c.comp || str(sel, "app.kubernetes.io/name") != "zeroray" {
			t.Errorf("%s ServiceMonitor selector = %v", name, sel)
		}
		// The selected metrics Service carries the selector labels.
		svc := find(t, sm, "Service", c.ns, name+"-metrics")
		if str(svc, "metadata", "labels", "app.kubernetes.io/component") != c.comp {
			t.Errorf("%s-metrics Service labels = %v", name, get(svc, "metadata", "labels"))
		}
	}

	// Existing listener Secrets: the issuer is in ca.crt, or a chosen key.
	own := []string{"--set", "metrics.enabled=true", "--set", "metrics.tls.controlplaneSecret=cp-metrics",
		"--set", "metrics.tls.dataplaneSecret=dp-metrics", "--set-json", `metrics.scrapeFrom=[{"podSelector":{}}]`,
		"--set", "monitoring.serviceMonitor.enabled=true"}
	ep := list(find(t, renderK3d(t, own...), "ServiceMonitor", dpNS, "zeroray-dataplane"), "spec", "endpoints")[0]
	if str(ep, "tlsConfig", "ca", "secret", "name") != "dp-metrics" || str(ep, "tlsConfig", "ca", "secret", "key") != "ca.crt" {
		t.Errorf("existing Secret: CA = %v, want ca.crt of dp-metrics", get(ep, "tlsConfig", "ca"))
	}
	ep = list(find(t, renderK3d(t, append(own, "--set", "monitoring.tlsCA.key=issuer.crt")...), "ServiceMonitor", cpNS, "zeroray-controlplane"), "spec", "endpoints")[0]
	if str(ep, "tlsConfig", "ca", "secret", "key") != "issuer.crt" {
		t.Errorf("monitoring.tlsCA.key: CA = %v", get(ep, "tlsConfig", "ca"))
	}
	// A per-component key overrides the shared one for that component only
	// (Secrets from different issuers, #189).
	objs := renderK3d(t, append(own, "--set", "monitoring.tlsCA.key=issuer.crt", "--set", "monitoring.tlsCA.dataplaneKey=tls.crt")...)
	if k := str(list(find(t, objs, "ServiceMonitor", dpNS, "zeroray-dataplane"), "spec", "endpoints")[0], "tlsConfig", "ca", "secret", "key"); k != "tls.crt" {
		t.Errorf("monitoring.tlsCA.dataplaneKey: data plane CA key = %q, want tls.crt", k)
	}
	if k := str(list(find(t, objs, "ServiceMonitor", cpNS, "zeroray-controlplane"), "spec", "endpoints")[0], "tlsConfig", "ca", "secret", "key"); k != "issuer.crt" {
		t.Errorf("monitoring.tlsCA.dataplaneKey: control plane CA key = %q, want issuer.crt", k)
	}
	objs = renderK3d(t, append(own, "--set", "monitoring.tlsCA.controlplaneKey=chain.pem")...)
	if k := str(list(find(t, objs, "ServiceMonitor", cpNS, "zeroray-controlplane"), "spec", "endpoints")[0], "tlsConfig", "ca", "secret", "key"); k != "chain.pem" {
		t.Errorf("monitoring.tlsCA.controlplaneKey: control plane CA key = %q, want chain.pem", k)
	}
	if k := str(list(find(t, objs, "ServiceMonitor", dpNS, "zeroray-dataplane"), "spec", "endpoints")[0], "tlsConfig", "ca", "secret", "key"); k != "ca.crt" {
		t.Errorf("monitoring.tlsCA.controlplaneKey: data plane CA key = %q, want ca.crt", k)
	}
}

// TestPrometheusRuleAndDashboards_FR_MON_04: the PrometheusRule carries the
// groups of deploy/grafana/zeroray-alerts.yaml unchanged, and the
// dashboard ConfigMap carries both dashboards byte for byte with the
// Grafana sidecar label (FR-MON-04, FR-MON-05).
func TestPrometheusRuleAndDashboards_FR_MON_04(t *testing.T) {
	objs := renderK3d(t, "--set", "monitoring.prometheusRule.enabled=true", "--set", "monitoring.prometheusRule.labels.role=alert-rules",
		"--set", "monitoring.grafanaDashboards.enabled=true", "--set", "monitoring.grafanaDashboards.annotations.grafana_folder=ZeroRay")
	rule := find(t, objs, "PrometheusRule", cpNS, "zeroray")
	if str(rule, "metadata", "labels", "role") != "alert-rules" {
		t.Errorf("PrometheusRule labels = %v", get(rule, "metadata", "labels"))
	}
	raw, err := grafana.Files.ReadFile(grafana.Rules)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	if err := yaml.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(get(rule, "spec", "groups"), want["groups"]) {
		t.Error("PrometheusRule spec.groups differ from deploy/grafana/zeroray-alerts.yaml")
	}

	cm := find(t, objs, "ConfigMap", cpNS, "zeroray-grafana-dashboards")
	if str(cm, "metadata", "labels", "grafana_dashboard") != "1" || str(cm, "metadata", "annotations", "grafana_folder") != "ZeroRay" {
		t.Errorf("dashboard ConfigMap metadata = %v", get(cm, "metadata"))
	}
	data, _ := get(cm, "data").(map[string]any)
	if len(data) != len(grafana.Dashboards) {
		t.Errorf("dashboard ConfigMap keys = %d, want %v", len(data), grafana.Dashboards)
	}
	for _, name := range grafana.Dashboards {
		src, err := grafana.Files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := data[name].(string); got != string(src) {
			t.Errorf("dashboard ConfigMap %s differs from deploy/grafana/%s", name, name)
		}
	}

	// Namespaces can be chosen; topology dmz defaults to the data plane
	// namespace.
	moved := renderK3d(t, "--set", "monitoring.prometheusRule.enabled=true", "--set", "monitoring.prometheusRule.namespace=monitoring",
		"--set", "monitoring.grafanaDashboards.enabled=true", "--set", "monitoring.grafanaDashboards.namespace=grafana")
	find(t, moved, "PrometheusRule", "monitoring", "zeroray")
	find(t, moved, "ConfigMap", "grafana", "zeroray-grafana-dashboards")
	dmz, err := render(t, append(splitBase(t), "--set", "topology=dmz",
		"--set-json", `dataplane.networkPolicy.edgeFrom=["172.19.0.0/16"]`,
		"--set", "monitoring.prometheusRule.enabled=true", "--set", "monitoring.grafanaDashboards.enabled=true")...)
	if err != nil {
		t.Fatalf("dmz: %v", err)
	}
	find(t, dmz, "PrometheusRule", dpNS, "zeroray")
	find(t, dmz, "ConfigMap", dpNS, "zeroray-grafana-dashboards")
}

// TestMonitoringValuesRejected_FR_MON_04: monitors need the scrapable
// listener, and only one kind of monitor may scrape the pods.
func TestMonitoringValuesRejected_FR_MON_04(t *testing.T) {
	root := repoRoot(t)
	base := []string{"-f", filepath.Join(root, "deploy/helm/zeroray/values-k3d.yaml"),
		"--set-file", "keycloak.bundled.realmTemplate=" + filepath.Join(root, "test/fixtures/keycloak/realm-zeroray-dev.json.tmpl")}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--set", "monitoring.serviceMonitor.enabled=true"}, "need metrics.enabled"},
		{[]string{"--set", "monitoring.podMonitor.enabled=true"}, "need metrics.enabled"},
		{metricsOn("--set", "monitoring.serviceMonitor.enabled=true", "--set", "monitoring.podMonitor.enabled=true"), "switch on one of them"},
	} {
		if _, err := render(t, append(append([]string{}, base...), c.args...)...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: err = %v, want %q", c.args, err, c.want)
		}
	}
}
