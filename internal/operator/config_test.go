package operator

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

func validConfig() *Config {
	c := Defaults()
	c.Operator.Instance = "prod"
	c.Operator.Namespace = "zeroray-operator"
	c.Operator.AdminAPI.URL = "https://admin.example.com/api/admin/v1"
	c.Operator.Tokens.SystemAdministrator.Secret = "zeroray-operator-sysadmin"
	c.Operator.Tokens.PolicyAdministrator.Secret = "zeroray-operator-policyadmin"
	return c
}

// TestConfigValidation_FR_ADM_08: the instance name is required (ADR-0085
// owner decision 3) and the allowlists are checked.
func TestConfigValidation_FR_ADM_08(t *testing.T) {
	if err := validConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Config){
		"no instance":        func(c *Config) { c.Operator.Instance = "" },
		"instance with /":    func(c *Config) { c.Operator.Instance = "a/b" },
		"bad suffix":         func(c *Config) { c.Operator.InstanceSuffix = "Not/OK" },
		"no namespace":       func(c *Config) { c.Operator.Namespace = "" },
		"no url":             func(c *Config) { c.Operator.AdminAPI.URL = "" },
		"plain http":         func(c *Config) { c.Operator.AdminAPI.URL = "http://admin.example.com/api/admin/v1" },
		"no tokens":          func(c *Config) { c.Operator.Tokens = Tokens{RefreshInterval: time.Second} },
		"short resync":       func(c *Config) { c.Operator.ResyncPeriod = time.Second },
		"bad watch ns":       func(c *Config) { c.Operator.WatchNamespaces = []string{"Bad_NS"} },
		"bad cluster domain": func(c *Config) { c.Operator.Ingress.ClusterDomain = "Cluster_Local" },
		"bad external id":    func(c *Config) { c.Operator.ExternalRayGroups = []ExternalRayGroup{{ID: "x"}} },
		"bad adoption kind": func(c *Config) {
			c.Operator.Adoption = []AdoptionEntry{{ID: newID(), Kind: "Ingress", Namespace: "a", Name: "b"}}
		},
		"cluster adoption with namespace": func(c *Config) {
			c.Operator.Adoption = []AdoptionEntry{{ID: newID(), Kind: KindClusterAccessPolicy, Namespace: "a", Name: "b"}}
		},
		"ray data plane URL with path": func(c *Config) { c.Operator.Rays.DataPlaneURL = "https://tunnel.example.com/x" },
		"ray token lifetime over 24h":  func(c *Config) { c.Operator.Rays.EnrollmentTokenLifetime = 25 * time.Hour },
		"ray token lifetime under 5m":  func(c *Config) { c.Operator.Rays.EnrollmentTokenLifetime = time.Minute },
		"ray poll interval":            func(c *Config) { c.Operator.Rays.PollInterval = 0 },
		"ray dns without ports":        func(c *Config) { c.Operator.Rays.NetworkPolicy.DNS.Ports = nil },
		"ray data plane port":          func(c *Config) { c.Operator.Rays.NetworkPolicy.DataPlane.Ports = []int{70000} },
		"ray peer unknown field": func(c *Config) {
			c.Operator.Rays.NetworkPolicy.DataPlane.To = []map[string]any{{"cidr": "10.0.0.0/8"}}
		},
		"ray empty peer": func(c *Config) { c.Operator.Rays.NetworkPolicy.DataPlane.To = []map[string]any{{}} },
		"bad selector": func(c *Config) {
			c.Operator.ExternalRayGroups = []ExternalRayGroup{{ID: newID(), AllowedNamespaces: &NamespaceSelector{
				MatchExpressions: []struct {
					Key      string   `yaml:"key"`
					Operator string   `yaml:"operator"`
					Values   []string `yaml:"values"`
				}{{Key: "team", Operator: "Sometimes"}}}}}
		},
	} {
		c := validConfig()
		mut(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := validConfig()
	c.Operator.Tokens.PolicyAdministrator = SecretKey{Key: "token"}
	if err := c.Validate(); err != nil {
		t.Fatalf("one token is enough: %v", err)
	}
	c = validConfig()
	c.Operator.Rays.DataPlaneURL = "https://tunnel.example.com:8443"
	c.Operator.Rays.NetworkPolicy.DataPlane.To = []map[string]any{{"ipBlock": map[string]any{"cidr": "203.0.113.10/32"}}}
	if err := c.Validate(); err != nil {
		t.Fatalf("in-cluster ray settings: %v", err)
	}
}

// TestResolveInstance_FR_ADM_08: the kube-system UID is appended by default.
func TestResolveInstance_FR_ADM_08(t *testing.T) {
	scheme, _ := NewScheme()
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "0b8f-uid"}}).Build()
	s := validConfig().Operator
	for suffix, want := range map[string]string{SuffixKubeSystemUID: "prod-0b8f-uid", SuffixNone: "prod", "old": "prod-old"} {
		s.InstanceSuffix = suffix
		got, err := ResolveInstance(context.Background(), c, s)
		if err != nil || got != want {
			t.Fatalf("%s: %q %v, want %q", suffix, got, err, want)
		}
	}
}

// TestTokenStore_FR_ADM_08: tokens are read from Secrets in the operator
// namespace and again after a change, their expiry is exported and warned
// about 30 days ahead, and their values are never logged.
func TestTokenStore_FR_ADM_08(t *testing.T) {
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "zeroray-operator", Name: "sys"}, Data: map[string][]byte{"token": []byte(sysToken + "\n")}}
	h := newHarness(t, sec)
	exp := time.Now().Add(10 * 24 * time.Hour).Truncate(time.Second)
	h.api.expires = &exp
	var logs strings.Builder
	cfg := Tokens{SystemAdministrator: SecretKey{Secret: "sys", Key: "token"}, PolicyAdministrator: SecretKey{Secret: "pol", Key: "token"}, RefreshInterval: time.Second}
	ts := NewTokenStore(h.k8s, "zeroray-operator", cfg, slog.New(slog.NewJSONHandler(&logs, nil)), h.metrics)
	api, _ := NewAdminAPI(h.api.URL, h.api.Client, ts)
	ts.API = api
	ts.Refresh(context.Background())
	if tok, ok := ts.Token(RoleSystemAdministrator); !ok || tok != sysToken {
		t.Fatalf("token %q %v", tok, ok)
	}
	if ts.Has(RolePolicyAdministrator) {
		t.Fatal("policy token without a Secret")
	}
	if v := testutil.ToFloat64(h.metrics.TokenExpiry.WithLabelValues("system_administrator")); v != float64(exp.Unix()) {
		t.Fatalf("expiry metric %v", v)
	}
	if _, soon := ts.ExpiringSoon(RoleSystemAdministrator, time.Now()); !soon {
		t.Fatal("not expiring soon")
	}
	sec.Data["token"] = []byte(policyToken)
	h.update(sec)
	ts.Refresh(context.Background())
	if tok, _ := ts.Token(RoleSystemAdministrator); tok != policyToken {
		t.Fatal("rotated token not read")
	}
	if strings.Contains(logs.String(), sysToken) || strings.Contains(logs.String(), policyToken) {
		t.Fatal("token value logged")
	}
	if !strings.Contains(logs.String(), "does not hold its role") {
		t.Fatalf("no warning for a token without its role: %s", logs.String())
	}

	// The warning Event on the objects of that role.
	h.tokens = ts
	sec.Data["token"] = []byte(sysToken)
	h.update(sec)
	ts.Refresh(context.Background())
	rg := rayGroup("team-a", "edge")
	h.create(rg)
	h.events()
	h.mustReconcile(rg)
	found := false
	for _, e := range h.events() {
		found = found || strings.HasPrefix(e, "Warning "+v1alpha1.EventTokenExpiring)
	}
	if !found {
		t.Fatal("no TokenExpiring event")
	}
	// Once per token and day, not on every reconcile.
	rg2 := rayGroup("team-a", "other")
	h.create(rg2)
	h.mustReconcile(rg)
	h.mustReconcile(rg2)
	for _, e := range h.events() {
		if strings.HasPrefix(e, "Warning "+v1alpha1.EventTokenExpiring) {
			t.Fatalf("TokenExpiring repeated: %s", e)
		}
	}
	h.now = h.now.Add(TokenExpiryReminder)
	h.mustReconcile(rg)
	found = false
	for _, e := range h.events() {
		found = found || strings.HasPrefix(e, "Warning "+v1alpha1.EventTokenExpiring)
	}
	if !found {
		t.Fatal("no reminder a day later")
	}

	// A new token without a known expiry: the old expiry is gone from the
	// gauge, and no warning is due.
	h.api.expires = nil
	sec.Data["token"] = []byte(sysToken + " ")
	h.update(sec)
	ts.tokens[RoleSystemAdministrator] = "previous"
	ts.Refresh(context.Background())
	if n := testutil.CollectAndCount(h.metrics.TokenExpiry); n != 0 {
		t.Fatalf("expiry gauge has %d series after the token changed", n)
	}
	if _, due := ts.ExpiryWarning(RoleSystemAdministrator, h.now.Add(48*time.Hour)); due {
		t.Fatal("warning due for a token without a known expiry")
	}
}

// TestAssignPolicyNeedsIfMatch_FR_ADM_08: the operator never assigns or
// clears a policy without If-Match (ADR-0085 decision 6).
func TestAssignPolicyNeedsIfMatch_FR_ADM_08(t *testing.T) {
	h := newHarness(t)
	api, err := NewAdminAPI(h.api.URL, h.api.Client, h.tokens)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := api.AssignPolicy(context.Background(), newID(), "", nil); err == nil || !strings.Contains(err.Error(), "If-Match") {
		t.Fatalf("err %v, want a refusal without If-Match", err)
	}
	if len(h.api.Calls()) != 0 {
		t.Fatal("request sent without If-Match")
	}
}

// TestDiff_FR_ADM_08: the merge patch rules of the drift correction.
func TestDiff_FR_ADM_08(t *testing.T) {
	desired, _ := toObject(map[string]any{
		"name": "a", "enabled": nil, "http": map[string]any{"tls_verify": true, "ca_bundle_pem": nil},
		"document": map[string]any{"root": map[string]any{"all": []any{1}}}, "remote": map[string]any{"clipboard": false},
	})
	current, _ := toObject(map[string]any{
		"name": "a", "enabled": true, "http": map[string]any{"tls_verify": true, "ca_bundle_pem": "x", "extra": 1},
		"document": map[string]any{"root": map[string]any{"all": []any{1.0}}, "schema": "s"}, "id": "keep",
	})
	patch, paths := diff(desired, current, "")
	raw, _ := json.Marshal(patch)
	want := `{"document":{"root":{"all":[1]}},"enabled":null,"http":{"ca_bundle_pem":null},"remote":{"clipboard":false}}`
	if string(raw) != want {
		t.Fatalf("patch %s, want %s", raw, want)
	}
	if strings.Join(paths, ",") != "document,enabled,http.ca_bundle_pem,remote" {
		t.Fatalf("paths %v", paths)
	}
	if !jsonEqual(json.Number("60"), json.Number("60.0")) || jsonEqual(json.Number("1"), "1") {
		t.Fatal("jsonEqual numbers")
	}
	d := object{"http": object{}, "description": "x"}
	completeDesired(d, map[string]any{"enabled": true, "http.tls_verify": true, "remote.clipboard": false}, []string{"description", "http.ca_bundle_pem", "remote.rdp.domain"})
	raw, _ = json.Marshal(d)
	if string(raw) != `{"description":"x","enabled":true,"http":{"ca_bundle_pem":null,"tls_verify":true}}` {
		t.Fatalf("completeDesired %s", raw)
	}
}
