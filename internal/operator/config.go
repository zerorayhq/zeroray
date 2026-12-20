package operator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"time"

	"github.com/google/uuid"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/zerorayhq/zeroray/internal/platform/config"
)

// DefaultResyncPeriod is the periodic resync of every custom resource,
// because the Admin API has no watch (ADR-0085 decision 6).
const DefaultResyncPeriod = 10 * time.Minute

// Instance suffix modes (ADR-0085 owner decision 3).
const (
	// SuffixKubeSystemUID appends the UID of the kube-system namespace.
	SuffixKubeSystemUID = "kube-system-uid"
	// SuffixNone uses the instance name as it is. The guide warns against it.
	SuffixNone = "none"
)

// Config is the operator configuration (ADR-0085 decision 10). It is
// loaded from the YAML file named by -config or ZERORAY_CONFIG and from
// ZERORAY_* environment variables (ADR-0006).
type Config struct {
	config.Common `yaml:",inline"`
	Operator      Settings `yaml:"operator"`
}

// Settings are the operator-specific settings.
type Settings struct {
	// Instance is the operator's instance name in managed_by.id
	// (<instance>/<namespace>/<Kind>/<name>). Required; unique per cluster
	// and installation (ADR-0085 owner decision 3).
	Instance string `yaml:"instance"`
	// InstanceSuffix is kube-system-uid (default: "-<UID of kube-system>" is
	// appended to Instance), none, or an explicit suffix appended as
	// "-<suffix>" (for example the old UID after a cluster rebuild).
	InstanceSuffix string `yaml:"instance_suffix"`
	// Namespace is the operator's own namespace: the token Secrets and the
	// leader election lease live there (ZERORAY_OPERATOR_NAMESPACE, from
	// the downward API).
	Namespace string `yaml:"namespace"`
	// WatchNamespaces limits the namespaced kinds to these namespaces;
	// empty watches the whole cluster. ClusterAccessPolicy is always
	// watched.
	WatchNamespaces []string `yaml:"watch_namespaces"`
	// ResyncPeriod is the periodic drift check of every custom resource.
	ResyncPeriod time.Duration  `yaml:"resync_period"`
	AdminAPI     AdminAPIConfig `yaml:"admin_api"`
	Tokens       Tokens         `yaml:"tokens"`
	// LeaderElection is on by default, for two replicas.
	LeaderElection LeaderElection `yaml:"leader_election"`
	// ExternalRayGroups lists the ray groups that no custom resource
	// manages and that Applications may use through rayGroupRef.id, each
	// with the namespaces it admits (ADR-0085 decision 3.1).
	ExternalRayGroups []ExternalRayGroup `yaml:"external_ray_groups"`
	// Adoption lists existing resources that the named custom resource may
	// adopt with the annotation zeroray.io/adopt-id (ADR-0085 decision 6,
	// adoption case 2). Only the cluster administrator sets it.
	Adoption []AdoptionEntry `yaml:"adoption"`
	// Rays configures the in-cluster rays of RayGroup spec.rays (ADR-0085
	// decision 3.4).
	Rays RaySettings `yaml:"rays"`
	// Ingress configures the Ingress adapter (ADR-0085 decision 11).
	Ingress IngressSettings `yaml:"ingress"`
}

// IngressSettings configure the Ingress adapter: Ingresses of an
// IngressClass with the controller zeroray.io/ingress-controller become
// operator-owned Applications (ADR-0085 decision 11, FR-ADM-09).
type IngressSettings struct {
	// Enabled switches the adapter on (off by default). Off, the operator
	// neither watches nor writes Ingresses, IngressClasses, Services or
	// ZeroRayIngressParameters (the chart then leaves out those permissions).
	Enabled bool `yaml:"enabled"`
	// ClusterDomain is the cluster's DNS domain: a backend Service becomes
	// the target <service>.<namespace>.svc.<cluster domain>.
	ClusterDomain string `yaml:"cluster_domain"`
}

// RaySettings are the defaults and limits of in-cluster rays.
type RaySettings struct {
	// Enabled switches in-cluster rays on (the default). Off, the operator
	// neither watches nor writes StatefulSets, Services, NetworkPolicies or
	// enrollment Secrets, and a RayGroup with spec.rays reports
	// InvalidSpec (the chart then leaves out the RBAC rules for them).
	Enabled bool `yaml:"enabled"`
	// Image is the default ray image: the ray image of the operator's
	// version (the chart sets it).
	Image string `yaml:"image"`
	// DataPlaneURL is the default tunnel host,
	// https://tunnel.<base domain>.
	DataPlaneURL string `yaml:"data_plane_url"`
	// EnrollmentTokenLifetime is the lifetime of the enrollment tokens the
	// operator issues: 1h by default, at most 24h (section 4.5).
	EnrollmentTokenLifetime time.Duration `yaml:"enrollment_token_lifetime"`
	// PollInterval is how often a RayGroup is checked while one of its
	// rays is not online yet, because the Admin API has no watch.
	PollInterval time.Duration `yaml:"poll_interval"`
	// NetworkPolicy limits the rays' egress.
	NetworkPolicy RayNetworkPolicy `yaml:"network_policy"`
}

// RayNetworkPolicy is the NetworkPolicy of in-cluster rays: egress to DNS,
// to the data plane's tunnel endpoint and to the RayGroup's own namespace,
// no ingress (ADR-0085 decision 3.4).
type RayNetworkPolicy struct {
	Enabled bool `yaml:"enabled"`
	// DNS is the cluster DNS (UDP and TCP on its ports).
	DNS EgressTarget `yaml:"dns"`
	// DataPlane is the tunnel endpoint (TCP). NetworkPolicies see the pod
	// port after a Service's translation, so an in-cluster data plane needs
	// its pod port too.
	DataPlane EgressTarget `yaml:"data_plane"`
}

// EgressTarget is one egress destination: ports and NetworkPolicy peers.
type EgressTarget struct {
	Ports []int `yaml:"ports"`
	// To holds NetworkPolicyPeer objects in Kubernetes' own field names
	// (ipBlock, namespaceSelector, podSelector); empty means any destination.
	To []map[string]any `yaml:"to"`
}

// Peers converts To into NetworkPolicy peers.
func (e EgressTarget) Peers() ([]networkingv1.NetworkPolicyPeer, error) {
	out := make([]networkingv1.NetworkPolicyPeer, 0, len(e.To))
	for _, m := range e.To {
		raw, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var p networkingv1.NetworkPolicyPeer
		if err := dec.Decode(&p); err != nil {
			return nil, err
		}
		if p.IPBlock == nil && p.NamespaceSelector == nil && p.PodSelector == nil {
			return nil, errors.New("a peer needs ipBlock, namespaceSelector or podSelector")
		}
		out = append(out, p)
	}
	return out, nil
}

// AdminAPIConfig names the Admin API (IF-1).
type AdminAPIConfig struct {
	// URL is the base URL, for example https://admin.example.com/api/admin/v1.
	URL string `yaml:"url"`
	// CAFile is a PEM bundle that verifies the Admin API certificate in
	// addition to the system roots (mounted from a Secret or ConfigMap).
	CAFile string `yaml:"ca_file"`
	// Timeout bounds one request.
	Timeout time.Duration `yaml:"timeout"`
}

// Tokens names the Secrets in the operator namespace that hold the two API
// tokens (ADR-0085 decision 7). Either may be left out; the kinds it serves
// then report Forbidden.
type Tokens struct {
	SystemAdministrator SecretKey `yaml:"system_administrator"`
	PolicyAdministrator SecretKey `yaml:"policy_administrator"`
	// RefreshInterval is how often the Secrets are read again.
	RefreshInterval time.Duration `yaml:"refresh_interval"`
}

// SecretKey is a key of a Secret in the operator namespace.
type SecretKey struct {
	Secret string `yaml:"secret"`
	Key    string `yaml:"key"`
}

// Configured reports whether the Secret is named.
func (s SecretKey) Configured() bool { return s.Secret != "" }

// LeaderElection configures the Lease based leader election.
type LeaderElection struct {
	Enabled bool `yaml:"enabled"`
	// LeaseName is the Lease in the operator namespace.
	LeaseName string `yaml:"lease_name"`
}

// ExternalRayGroup is one entry of Settings.ExternalRayGroups.
type ExternalRayGroup struct {
	ID string `yaml:"id"`
	// AllowedNamespaces selects the namespaces by their labels. Absent
	// admits no namespace; an empty selector admits every namespace.
	AllowedNamespaces *NamespaceSelector `yaml:"allowed_namespaces"`
}

// NamespaceSelector is a label selector on namespaces, written in the
// configuration's snake_case.
type NamespaceSelector struct {
	MatchLabels      map[string]string `yaml:"match_labels"`
	MatchExpressions []struct {
		Key      string   `yaml:"key"`
		Operator string   `yaml:"operator"`
		Values   []string `yaml:"values"`
	} `yaml:"match_expressions"`
}

// LabelSelector converts the selector.
func (s *NamespaceSelector) LabelSelector() *metav1.LabelSelector {
	if s == nil {
		return nil
	}
	out := &metav1.LabelSelector{MatchLabels: s.MatchLabels}
	for _, e := range s.MatchExpressions {
		out.MatchExpressions = append(out.MatchExpressions, metav1.LabelSelectorRequirement{
			Key: e.Key, Operator: metav1.LabelSelectorOperator(e.Operator), Values: e.Values,
		})
	}
	return out
}

// AdoptionEntry allows one custom resource to adopt one existing resource.
type AdoptionEntry struct {
	// ID of the Admin API resource.
	ID string `yaml:"id"`
	// Kind is Application, AccessPolicy, ClusterAccessPolicy or RayGroup.
	Kind string `yaml:"kind"`
	// Namespace of the custom resource; empty for ClusterAccessPolicy.
	Namespace string `yaml:"namespace"`
	Name      string `yaml:"name"`
}

// Defaults returns the configuration defaults.
func Defaults() *Config {
	return &Config{
		Common: config.DefaultCommon(),
		Operator: Settings{
			InstanceSuffix: SuffixKubeSystemUID,
			ResyncPeriod:   DefaultResyncPeriod,
			AdminAPI:       AdminAPIConfig{Timeout: 30 * time.Second},
			Tokens: Tokens{
				SystemAdministrator: SecretKey{Key: "token"},
				PolicyAdministrator: SecretKey{Key: "token"},
				RefreshInterval:     30 * time.Second,
			},
			LeaderElection: LeaderElection{Enabled: true, LeaseName: "zeroray-operator"},
			Rays: RaySettings{
				Enabled:                 true,
				EnrollmentTokenLifetime: time.Hour,
				PollInterval:            10 * time.Second,
				NetworkPolicy: RayNetworkPolicy{
					Enabled: true,
					DNS: EgressTarget{Ports: []int{53}, To: []map[string]any{{
						"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": "kube-system"}},
						"podSelector":       map[string]any{"matchLabels": map[string]any{"k8s-app": "kube-dns"}},
					}}},
					DataPlane: EgressTarget{Ports: []int{443}},
				},
			},
			Ingress: IngressSettings{ClusterDomain: "cluster.local"},
		},
	}
}

var instanceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

var kinds = map[string]bool{KindApplication: true, KindAccessPolicy: true, KindClusterAccessPolicy: true, KindRayGroup: true}

// Validate implements config.Validator.
func (c *Config) Validate() error {
	if err := c.Common.Validate(); err != nil {
		return err
	}
	s := c.Operator
	if s.Instance == "" {
		return errors.New("operator.instance is required (ZERORAY_OPERATOR_INSTANCE): a name unique per cluster and installation (ADR-0085)")
	}
	if !instanceName.MatchString(s.Instance) {
		return errors.New("operator.instance must be a lowercase DNS label")
	}
	if s.InstanceSuffix == "" {
		return errors.New("operator.instance_suffix must be kube-system-uid, none or an explicit suffix")
	}
	if s.InstanceSuffix != SuffixKubeSystemUID && s.InstanceSuffix != SuffixNone && !instanceName.MatchString(s.InstanceSuffix) {
		return errors.New("operator.instance_suffix must be kube-system-uid, none or a lowercase DNS label")
	}
	if s.Namespace == "" {
		return errors.New("operator.namespace is required (ZERORAY_OPERATOR_NAMESPACE, from the downward API)")
	}
	for _, ns := range s.WatchNamespaces {
		if errs := validation.IsDNS1123Label(ns); len(errs) > 0 {
			return fmt.Errorf("operator.watch_namespaces: %q is not a namespace name", ns)
		}
	}
	if s.ResyncPeriod < time.Minute {
		return errors.New("operator.resync_period must be at least 1m")
	}
	u, err := url.Parse(s.AdminAPI.URL)
	if err != nil || u.Host == "" || u.Scheme != "https" {
		return errors.New("operator.admin_api.url is required: https://<control plane host>/api/admin/v1 (TLS only, NFR-SEC-01)")
	}
	if s.AdminAPI.Timeout <= 0 {
		return errors.New("operator.admin_api.timeout must be positive")
	}
	for name, t := range map[string]SecretKey{"system_administrator": s.Tokens.SystemAdministrator, "policy_administrator": s.Tokens.PolicyAdministrator} {
		if t.Configured() && t.Key == "" {
			return fmt.Errorf("operator.tokens.%s.key is required with a secret", name)
		}
	}
	if !s.Tokens.SystemAdministrator.Configured() && !s.Tokens.PolicyAdministrator.Configured() {
		return errors.New("operator.tokens: at least one of system_administrator and policy_administrator is required")
	}
	if s.Tokens.RefreshInterval < time.Second {
		return errors.New("operator.tokens.refresh_interval must be at least 1s")
	}
	if s.LeaderElection.Enabled && s.LeaderElection.LeaseName == "" {
		return errors.New("operator.leader_election.lease_name is required")
	}
	for i, g := range s.ExternalRayGroups {
		if _, err := uuid.Parse(g.ID); err != nil {
			return fmt.Errorf("operator.external_ray_groups[%d].id is not a resource ID", i)
		}
		if sel := g.AllowedNamespaces.LabelSelector(); sel != nil {
			if _, err := metav1.LabelSelectorAsSelector(sel); err != nil {
				return fmt.Errorf("operator.external_ray_groups[%d].allowed_namespaces: %w", i, err)
			}
		}
	}
	if err := s.Rays.validate(); err != nil {
		return err
	}
	if errs := validation.IsDNS1123Subdomain(s.Ingress.ClusterDomain); len(errs) > 0 {
		return errors.New("operator.ingress.cluster_domain must be a DNS name, for example cluster.local")
	}
	for i, a := range s.Adoption {
		if _, err := uuid.Parse(a.ID); err != nil {
			return fmt.Errorf("operator.adoption[%d].id is not a resource ID", i)
		}
		if !kinds[a.Kind] {
			return fmt.Errorf("operator.adoption[%d].kind must be Application, AccessPolicy, ClusterAccessPolicy or RayGroup", i)
		}
		if a.Name == "" || (a.Kind == KindClusterAccessPolicy) != (a.Namespace == "") {
			return fmt.Errorf("operator.adoption[%d] needs name, and namespace exactly for namespaced kinds", i)
		}
	}
	return nil
}

// MaxEnrollmentTokenLifetime is the longest lifetime of a ray enrollment
// token (section 4.5); the API refuses a longer one.
const MaxEnrollmentTokenLifetime = 24 * time.Hour

// minEnrollmentTokenLifetime is the API's minimum (expires_in_seconds 300).
const minEnrollmentTokenLifetime = 5 * time.Minute

func (s RaySettings) validate() error {
	if s.DataPlaneURL != "" {
		if err := checkDataPlaneURL(s.DataPlaneURL); err != nil {
			return fmt.Errorf("operator.rays.data_plane_url: %w", err)
		}
	}
	if s.EnrollmentTokenLifetime < minEnrollmentTokenLifetime || s.EnrollmentTokenLifetime > MaxEnrollmentTokenLifetime ||
		s.EnrollmentTokenLifetime%time.Second != 0 {
		return errors.New("operator.rays.enrollment_token_lifetime must be whole seconds between 5m and 24h (section 4.5)")
	}
	if s.PollInterval < time.Second {
		return errors.New("operator.rays.poll_interval must be at least 1s")
	}
	for name, e := range map[string]EgressTarget{"dns": s.NetworkPolicy.DNS, "data_plane": s.NetworkPolicy.DataPlane} {
		if len(e.Ports) == 0 {
			return fmt.Errorf("operator.rays.network_policy.%s.ports must name at least one port", name)
		}
		for _, p := range e.Ports {
			if p < 1 || p > 65535 {
				return fmt.Errorf("operator.rays.network_policy.%s.ports: %d is not a port", name, p)
			}
		}
		if _, err := e.Peers(); err != nil {
			return fmt.Errorf("operator.rays.network_policy.%s.to: %w", name, err)
		}
	}
	return nil
}

// checkDataPlaneURL accepts https://<tunnel host>[:port] as the ray does
// (cmd/ray, enrollment.dataplane_url).
func checkDataPlaneURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must be https://<tunnel host>[:port]")
	}
	return nil
}

// selectorMatches reports whether sel admits a namespace with these labels.
// A nil selector admits nothing; an empty one admits everything (ADR-0085
// decision 3).
func selectorMatches(sel *metav1.LabelSelector, nsLabels map[string]string) (bool, error) {
	if sel == nil {
		return false, nil
	}
	s, err := metav1.LabelSelectorAsSelector(sel)
	if err != nil {
		return false, err
	}
	return s.Matches(labels.Set(nsLabels)), nil
}
