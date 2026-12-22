package operator

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

// Field indexes of Application by what it references.
const (
	indexRayGroup = "zeroray.io/rayGroupRef"
	indexPolicy   = "zeroray.io/policyRef"
	indexSource   = "zeroray.io/valuesFrom"
	// indexConsent marks Applications whose consent depends on their
	// namespace's labels: a ClusterAccessPolicy reference or an external
	// ray group (ADR-0085 decisions 3.1 and 3.2).
	indexConsent = "zeroray.io/namespaceConsent"
)

// NewScheme returns the scheme with the core kinds and the ZeroRay kinds.
func NewScheme() (*runtime.Scheme, error) {
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		return nil, err
	}
	if err := v1alpha1.AddToScheme(s); err != nil {
		return nil, err
	}
	return s, nil
}

// ResolveInstance returns the instance name with its suffix (ADR-0085
// owner decision 3): by default "-<UID of the kube-system namespace>", so
// the name is unique per cluster.
func ResolveInstance(ctx context.Context, reader client.Reader, s Settings) (string, error) {
	switch s.InstanceSuffix {
	case SuffixNone:
		return s.Instance, nil
	case SuffixKubeSystemUID:
		var ns corev1.Namespace
		if err := reader.Get(ctx, types.NamespacedName{Name: "kube-system"}, &ns); err != nil {
			return "", fmt.Errorf("read the kube-system namespace for the instance suffix: %w", err)
		}
		if ns.UID == "" {
			return "", errors.New("the kube-system namespace has no UID")
		}
		return s.Instance + "-" + string(ns.UID), nil
	default:
		return s.Instance + "-" + s.InstanceSuffix, nil
	}
}

// AdminHTTPClient returns the HTTP client for the Admin API: TLS 1.3
// (NFR-SEC-01) with the system roots plus the configured CA file.
func AdminHTTPClient(c AdminAPIConfig) (*http.Client, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if c.CAFile != "" {
		raw, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("operator.admin_api.ca_file: %w", err)
		}
		if !roots.AppendCertsFromPEM(raw) {
			return nil, errors.New("operator.admin_api.ca_file holds no certificate")
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
	return &http.Client{Transport: tr, Timeout: c.Timeout}, nil
}

// Options are the inputs of NewManager.
type Options struct {
	Settings   Settings
	RestConfig *rest.Config
	Logger     *slog.Logger
	Metrics    *Metrics
	// HTTPClient talks to the Admin API; nil builds one from the settings.
	HTTPClient *http.Client
	// Instance is the resolved instance name; empty resolves it.
	Instance string
	// SkipNameValidation allows several managers in one test process.
	SkipNameValidation bool
}

// NewManager builds the controller manager with the four reconcilers,
// leader election, the token store and no metrics or probe listener of its
// own: /metrics, /healthz and /readyz are served by the platform's
// observability listener (api/spec/observability.md).
func NewManager(ctx context.Context, o Options) (manager.Manager, *TokenStore, error) {
	ctrl.SetLogger(logr.FromSlogHandler(o.Logger.Handler()))
	scheme, err := NewScheme()
	if err != nil {
		return nil, nil, err
	}
	s := o.Settings
	cacheOpts := cache.Options{}
	if len(s.WatchNamespaces) > 0 {
		cacheOpts.DefaultNamespaces = map[string]cache.Config{}
		for _, ns := range s.WatchNamespaces {
			cacheOpts.DefaultNamespaces[ns] = cache.Config{}
		}
	}
	mgr, err := ctrl.NewManager(o.RestConfig, ctrl.Options{
		Scheme: scheme,
		Cache:  cacheOpts,
		// Secrets and ConfigMaps of the watched namespaces are never cached
		// in full (issue #327): reads go to the API server, and the watches
		// below keep only their metadata, so the operator's memory does not
		// grow with the Secrets of the applications' namespaces.
		Client:                        client.Options{Cache: &client.CacheOptions{DisableFor: []client.Object{&corev1.Secret{}, &corev1.ConfigMap{}}}},
		Metrics:                       metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress:        "0",
		LeaderElection:                s.LeaderElection.Enabled,
		LeaderElectionID:              s.LeaderElection.LeaseName,
		LeaderElectionNamespace:       s.Namespace,
		LeaderElectionReleaseOnCancel: true,
		Controller:                    ctrlConfig(o.SkipNameValidation),
	})
	if err != nil {
		return nil, nil, err
	}
	instance := o.Instance
	if instance == "" {
		if instance, err = ResolveInstance(ctx, mgr.GetAPIReader(), s); err != nil {
			return nil, nil, err
		}
	}
	tokens := NewTokenStore(mgr.GetAPIReader(), s.Namespace, s.Tokens, o.Logger, o.Metrics)
	hc := o.HTTPClient
	if hc == nil {
		if hc, err = AdminHTTPClient(s.AdminAPI); err != nil {
			return nil, nil, err
		}
	}
	api, err := NewAdminAPI(s.AdminAPI.URL, hc, tokens)
	if err != nil {
		return nil, nil, err
	}
	tokens.API = api
	if err := mgr.Add(tokens); err != nil {
		return nil, nil, err
	}
	if err := Register(ctx, mgr, mgr.GetEventRecorder("zeroray-operator"), api, tokens, s, instance, o.Metrics, o.Logger); err != nil {
		return nil, nil, err
	}
	o.Logger.Info("operator configured", "instance", instance, "watch_namespaces", fmt.Sprint(s.WatchNamespaces),
		"resync_period", s.ResyncPeriod.String(), "ingress_adapter", s.Ingress.Enabled,
		"system_administrator_configured", s.Tokens.SystemAdministrator.Configured(),
		"policy_administrator_configured", s.Tokens.PolicyAdministrator.Configured())
	return mgr, tokens, nil
}

// Register adds the four reconcilers, the Application indexes and, with
// operator.ingress.enabled, the Ingress adapter to mgr.
func Register(ctx context.Context, mgr manager.Manager, rec events.EventRecorder, api *AdminAPI, tokens *TokenStore,
	s Settings, instance string, m *Metrics, log *slog.Logger) error {
	idx := mgr.GetFieldIndexer()
	if err := idx.IndexField(ctx, &v1alpha1.Application{}, indexRayGroup, func(o client.Object) []string {
		if n := o.(*v1alpha1.Application).Spec.RayGroupRef.Name; n != "" {
			return []string{n}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := idx.IndexField(ctx, &v1alpha1.Application{}, indexPolicy, func(o client.Object) []string {
		if pr := o.(*v1alpha1.Application).Spec.PolicyRef; pr != nil {
			return []string{policyKey(pr.Kind, pr.Name)}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := idx.IndexField(ctx, &v1alpha1.Application{}, indexSource, func(o client.Object) []string {
		var out []string
		for _, src := range o.(*v1alpha1.Application).Spec.ValuesFrom {
			if src.SecretKeyRef != nil {
				out = append(out, "Secret/"+src.SecretKeyRef.Name)
			}
			if src.ConfigMapKeyRef != nil {
				out = append(out, "ConfigMap/"+src.ConfigMapKeyRef.Name)
			}
		}
		return out
	}); err != nil {
		return err
	}

	if err := idx.IndexField(ctx, &v1alpha1.Application{}, indexConsent, func(o client.Object) []string {
		a := o.(*v1alpha1.Application)
		if a.Spec.RayGroupRef.ID != "" || (a.Spec.PolicyRef != nil && a.Spec.PolicyRef.Kind == KindClusterAccessPolicy) {
			return []string{"true"}
		}
		return nil
	}); err != nil {
		return err
	}

	newRec := func(k kindHandler) *Reconciler {
		return &Reconciler{Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Recorder: rec, API: api, Tokens: tokens,
			Settings: s, Instance: instance, Metrics: m, Log: log, kind: k}
	}
	own := builder.WithPredicates(ownPredicate())
	// The StatefulSet, Service and NetworkPolicy of in-cluster rays
	// (ADR-0085 decision 3.4): a change made elsewhere to their spec, or
	// their deletion, is put back at once. With in-cluster rays switched
	// off the operator has no permission to watch them.
	owned := builder.WithPredicates(predicate.GenerationChangedPredicate{})
	rgb := ctrl.NewControllerManagedBy(mgr).Named("raygroup").For(&v1alpha1.RayGroup{}, own)
	if s.Rays.Enabled {
		rgb = rgb.Owns(&appsv1.StatefulSet{}, owned).
			Owns(&corev1.Service{}, owned).
			Owns(&networkingv1.NetworkPolicy{}, owned)
	}
	if err := rgb.Complete(newRec(rayGroupKind{})); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).Named("accesspolicy").
		For(&v1alpha1.AccessPolicy{}, own).Complete(newRec(policyKind{})); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).Named("clusteraccesspolicy").
		For(&v1alpha1.ClusterAccessPolicy{}, own).Complete(newRec(policyKind{cluster: true})); err != nil {
		return err
	}
	if s.Ingress.Enabled {
		if err := registerIngress(ctx, mgr, rec, api, tokens, s, log); err != nil {
			return err
		}
	}
	c := mgr.GetClient()
	byIndex := func(field string, key func(client.Object) (string, string)) handler.EventHandler {
		return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
			ns, v := key(o)
			var apps v1alpha1.ApplicationList
			opts := []client.ListOption{client.MatchingFields{field: v}}
			if ns != "" {
				opts = append(opts, client.InNamespace(ns))
			}
			if err := c.List(ctx, &apps, opts...); err != nil {
				log.Warn("list applications for a dependency", "error", err)
				return nil
			}
			reqs := make([]reconcile.Request, 0, len(apps.Items))
			for _, a := range apps.Items {
				reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: a.Namespace, Name: a.Name}})
			}
			return reqs
		})
	}
	dep := builder.WithPredicates(dependencyPredicate())
	changed := builder.WithPredicates(predicate.ResourceVersionChangedPredicate{})
	return ctrl.NewControllerManagedBy(mgr).Named("application").
		For(&v1alpha1.Application{}, own).
		Watches(&v1alpha1.RayGroup{}, byIndex(indexRayGroup, func(o client.Object) (string, string) {
			return o.GetNamespace(), o.GetName()
		}), dep).
		Watches(&v1alpha1.AccessPolicy{}, byIndex(indexPolicy, func(o client.Object) (string, string) {
			return o.GetNamespace(), policyKey(KindAccessPolicy, o.GetName())
		}), dep).
		Watches(&v1alpha1.ClusterAccessPolicy{}, byIndex(indexPolicy, func(o client.Object) (string, string) {
			return "", policyKey(KindClusterAccessPolicy, o.GetName())
		}), dep).
		// Only Applications that reference a Secret or ConfigMap are
		// enqueued (the index), and only when it really changed. The watches
		// cache metadata only; the reconciler reads the data from the API
		// server (the client's cache is off for both kinds).
		Watches(&corev1.Secret{}, byIndex(indexSource, func(o client.Object) (string, string) {
			return o.GetNamespace(), "Secret/" + o.GetName()
		}), changed, builder.OnlyMetadata).
		Watches(&corev1.ConfigMap{}, byIndex(indexSource, func(o client.Object) (string, string) {
			return o.GetNamespace(), "ConfigMap/" + o.GetName()
		}), changed, builder.OnlyMetadata).
		// A namespace's labels decide the consent of ClusterAccessPolicies
		// and external ray groups, so a label change applies at once
		// (ADR-0085, amendments of 2026-12-19, item 9.1).
		Watches(&corev1.Namespace{}, byIndex(indexConsent, func(o client.Object) (string, string) {
			return o.GetName(), "true"
		}), builder.WithPredicates(namespaceLabelsPredicate())).
		Complete(newRec(applicationKind{}))
}

// dependencyPredicate passes the changes of a RayGroup or policy that an
// Application depends on: its spec (generation), its .status.id, or the
// status of its Ready or Synced condition; and its creation and deletion.
func dependencyPredicate() predicate.Predicate {
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		if e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration() {
			return true
		}
		oldID, oldConds := dependencyStatus(e.ObjectOld)
		newID, newConds := dependencyStatus(e.ObjectNew)
		if oldID != newID {
			return true
		}
		for _, t := range []string{v1alpha1.ConditionReady, v1alpha1.ConditionSynced} {
			if conditionStatus(oldConds, t) != conditionStatus(newConds, t) {
				return true
			}
		}
		return false
	}}
}

func dependencyStatus(o client.Object) (string, []metav1.Condition) {
	switch d := o.(type) {
	case *v1alpha1.RayGroup:
		return d.Status.ID, d.Status.Conditions
	case *v1alpha1.AccessPolicy:
		return d.Status.ID, d.Status.Conditions
	case *v1alpha1.ClusterAccessPolicy:
		return d.Status.ID, d.Status.Conditions
	}
	return "", nil
}

func conditionStatus(conds []metav1.Condition, typ string) metav1.ConditionStatus {
	if c := meta.FindStatusCondition(conds, typ); c != nil {
		return c.Status
	}
	return ""
}

// namespaceLabelsPredicate passes label changes of a namespace only.
func namespaceLabelsPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc:  func(event.CreateEvent) bool { return false },
		DeleteFunc:  func(event.DeleteEvent) bool { return false },
		GenericFunc: func(event.GenericEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			return !maps.Equal(e.ObjectOld.GetLabels(), e.ObjectNew.GetLabels())
		},
	}
}

func policyKey(kind, name string) string {
	if kind == "" {
		kind = KindAccessPolicy
	}
	return kind + "/" + name
}

// ownPredicate passes spec changes, annotation changes (adopt-id and
// deletion-policy) and the start of a deletion, but not the operator's own
// status writes.
func ownPredicate() predicate.Predicate {
	return predicate.Or[client.Object](
		predicate.GenerationChangedPredicate{},
		predicate.AnnotationChangedPredicate{},
		predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
			return !e.ObjectNew.GetDeletionTimestamp().IsZero()
		}},
	)
}

// CacheSynced is a readiness check: the informers have synced.
func CacheSynced(mgr manager.Manager) func(context.Context) error {
	return func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if !mgr.GetCache().WaitForCacheSync(ctx) {
			return errors.New("informer caches not synced")
		}
		return nil
	}
}

func ctrlConfig(skipNameValidation bool) config.Controller {
	return config.Controller{SkipNameValidation: &skipNameValidation}
}
