package operator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

// Kind names.
const (
	KindApplication         = "Application"
	KindAccessPolicy        = "AccessPolicy"
	KindClusterAccessPolicy = "ClusterAccessPolicy"
	KindRayGroup            = "RayGroup"
)

// maxWriteAttempts bounds the re-read and re-check loop after 412.
const maxWriteAttempts = 5

// condError stops a reconcile with a Synced condition that is not true.
type condError struct {
	Reason  string
	Message string
	// Retry returns the error to controller-runtime, so the object backs
	// off with the rate limiter (ADR-0085 decision 6).
	Retry bool
	// RetryAfter is the server's Retry-After for 429 and 503; the
	// reconciler caps it at the resync period.
	RetryAfter time.Duration
	// NoToken: the operator has no API token for the role the call needs,
	// so the object is tried again after the next token refresh.
	NoToken bool
	// throttled: a repeated ServerUnsupported without a new attempt.
	throttled bool
	// stale: the Kubernetes object changed since it was read (a conflict
	// on update). The reconcile ends without a condition and runs again
	// with a fresh read.
	stale bool
}

// staleRequeue is the delay before a reconcile that met a stale object
// runs again; the object's update event usually comes first.
const staleRequeue = time.Second

func (e *condError) Error() string { return e.Reason + ": " + e.Message }

func condf(reason, format string, args ...any) *condError {
	return &condError{Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// apiCond maps an Admin API error to a condition (never with a secret: the
// message holds only the status, the problem code and its detail).
func apiCond(err error, what string) *condError {
	if errors.Is(err, errNoToken) {
		return &condError{Reason: v1alpha1.ReasonForbidden, Message: "the operator has no API token for " + what, NoToken: true}
	}
	var ae *apiError
	if !errors.As(err, &ae) {
		return &condError{Reason: v1alpha1.ReasonAPIError, Message: fmt.Sprintf("%s: %v", what, err), Retry: true}
	}
	c := &condError{Reason: v1alpha1.ReasonAPIError, Message: fmt.Sprintf("%s: %v", what, ae), Retry: true}
	switch ae.Status {
	case http.StatusUnauthorized:
		c.Reason = v1alpha1.ReasonUnauthorized
	case http.StatusForbidden:
		c.Reason = v1alpha1.ReasonForbidden
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		c.RetryAfter = ae.RetryAfter
	}
	return c
}

// commonStatus points at the status members every kind shares.
type commonStatus struct {
	ID                 *string
	ETag               *string
	ObservedGeneration *int64
	LastSyncTime       **metav1.Time
	Conditions         *[]metav1.Condition
}

// secretValue is a write-only value read from a Secret.
type secretValue struct {
	Value   string
	Version v1alpha1.ValuesFromVersion
	// SetFlag is the read-only *_set member that reports a stored value,
	// empty when the API has none for this path.
	SetFlag string
}

// plan is the desired state of one reconcile.
type plan struct {
	// Body holds the API members the CRD exposes, completed with defaults
	// and nulls (completeDesired), without write-only values.
	Body object
	// Immutable members are sent on create only; a different current value
	// is an InvalidSpec.
	Immutable []string
	// Secrets holds the write-only values by path.
	Secrets map[string]secretValue
	// Versions are the Secret and ConfigMap versions of every valuesFrom
	// path, kept in .status.valuesFromVersions.
	Versions map[string]v1alpha1.ValuesFromVersion
	// AssignPolicy, when set, is the policy ID the application must have;
	// nil clears the assignment (ADR-0085, amendments of 2026-12-19,
	// item 9.1).
	AssignPolicy *string
	// Withdrawn, when set, is a PolicyNotAllowed or RayGroupNotAllowed:
	// the referenced policy or external ray group is no longer allowed in
	// the application's namespace, so the operator only clears the
	// assignment of an existing application it owns and reports this
	// condition (items 9.1 and 9.1b).
	Withdrawn *condError
	// DepsReady reports whether the referenced objects are ready.
	DepsReady   bool
	DepsMessage string
	// WasSynced: the previous reconcile synced this generation, so a
	// difference now is drift made elsewhere.
	WasSynced bool
	// RequeueAfter, when positive, checks the object again sooner than
	// the resync period (in-cluster rays that are not online yet).
	RequeueAfter time.Duration
}

// releaseHook is implemented by kinds that must clean up before their
// resource is deleted or released (the in-cluster rays of a RayGroup).
type releaseHook interface {
	BeforeRelease(ctx context.Context, r *Reconciler, obj client.Object) *condError
}

// kindHandler adapts one custom resource kind.
type kindHandler interface {
	Kind() string
	Collection() string
	Role() Role
	NewObject() client.Object
	Status(client.Object) commonStatus
	// Plan resolves the spec into the desired state.
	Plan(ctx context.Context, r *Reconciler, obj client.Object) (*plan, *condError)
	// AfterSync runs after the resource matches the plan (the policy
	// assignment of an Application).
	AfterSync(ctx context.Context, r *Reconciler, obj client.Object, p *plan, cur object, etag string) (object, string, *condError)
	// Observe copies read-only members of the resource into the status.
	Observe(obj client.Object, cur object, p *plan)
	// Ready decides the Ready condition of a synced object.
	Ready(obj client.Object, cur object, p *plan) (bool, string, string)
}

// Reconciler reconciles one kind through the Admin API (ADR-0085 decision
// 6). It writes only resources that carry its marker, or that an
// administrator handed over, and never writes without If-Match.
type Reconciler struct {
	Client   client.Client
	Reader   client.Reader // uncached reads (namespaces)
	Recorder events.EventRecorder
	API      *AdminAPI
	Tokens   *TokenStore
	Settings Settings
	// Instance is the resolved instance name (with its suffix).
	Instance string
	Metrics  *Metrics
	Log      *slog.Logger
	Now      func() time.Time

	kind kindHandler

	// unsupported remembers, per object, the last attempt that ended in
	// ServerUnsupported, so the next attempt waits for a spec change or the
	// resync period (ADR-0085 decision 6). It is kept in memory: a restart
	// or a new leader costs at most one extra attempt.
	mu          sync.Mutex
	unsupported map[string]unsupportedMark
}

// objectKey identifies one incarnation of a custom resource.
func objectKey(obj client.Object) string {
	return string(obj.GetUID()) + "/" + obj.GetNamespace() + "/" + obj.GetName()
}

type unsupportedMark struct {
	generation int64
	at         time.Time
	message    string
}

// markerID is managed_by.id of a custom resource:
// <instance>/<namespace>/<Kind>/<name> (ADR-0085 decision 6).
func (r *Reconciler) markerID(obj client.Object) string {
	return r.markerIDOf(r.kind.Kind(), obj.GetNamespace(), obj.GetName())
}

// markerIDOf is managed_by.id of any custom resource of this operator.
func (r *Reconciler) markerIDOf(kind, namespace, name string) string {
	return r.Instance + "/" + namespace + "/" + kind + "/" + name
}

func (r *Reconciler) marker(obj client.Object) object {
	return object{"tool": v1alpha1.ManagedByTool, "id": r.markerID(obj)}
}

// ownership of a resource as its marker states it.
type ownership int

const (
	ownedByUs ownership = iota
	unmarked
	claimedElsewhere
)

func markerOf(cur object) (tool, id string, present bool) {
	m, ok := cur["managed_by"].(object)
	if !ok {
		return "", "", false
	}
	tool, _ = m["tool"].(string)
	id, _ = m["id"].(string)
	return tool, id, true
}

func (r *Reconciler) ownershipOf(obj client.Object, cur object) ownership {
	tool, id, present := markerOf(cur)
	switch {
	case !present:
		return unmarked
	case tool == v1alpha1.ManagedByTool && id == r.markerID(obj):
		return ownedByUs
	default:
		return claimedElsewhere
	}
}

func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Reconcile implements reconcile.Reconciler.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	obj := r.kind.NewObject()
	if err := r.Client.Get(ctx, req.NamespacedName, obj); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if rg, ok := obj.(*v1alpha1.RayGroup); ok && (rg.Spec.Rays != nil || len(rg.Status.Rays) > 0) {
		// In-cluster rays issue enrollment tokens from status.rays. A cached
		// copy can predate the last status patch (a reconcile queued by an
		// owned object's event runs before the cache sees the patch), and a
		// stale status.rays issues a second token per pod. Read it uncached.
		if err := r.Reader.Get(ctx, req.NamespacedName, obj); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}
	log := r.Log.With("kind", r.kind.Kind(), "namespace", obj.GetNamespace(), "name", obj.GetName())
	if !obj.GetDeletionTimestamp().IsZero() {
		return r.finalize(ctx, obj, log)
	}
	before := obj.DeepCopyObject().(client.Object)
	st := r.kind.Status(obj)
	p, cur, cerr := r.sync(ctx, obj, st, &before, log)
	if cerr != nil && cerr.stale {
		// Not an error: another writer changed the object first. Nothing
		// was written to ZeroRay; read again and start over.
		log.Debug("object changed concurrently; requeued", "detail", cerr.Message)
		return ctrl.Result{RequeueAfter: staleRequeue}, nil
	}
	r.noteUnsupported(obj, cerr)

	gen := obj.GetGeneration()
	prevSynced := conditionCopy(*st.Conditions, v1alpha1.ConditionSynced)
	prevReady := conditionCopy(*st.Conditions, v1alpha1.ConditionReady)
	*st.ObservedGeneration = gen
	ts := metav1.NewTime(r.now())
	synced := metav1.Condition{Type: v1alpha1.ConditionSynced, ObservedGeneration: gen, LastTransitionTime: ts}
	ready := metav1.Condition{Type: v1alpha1.ConditionReady, ObservedGeneration: gen, LastTransitionTime: ts}
	if cerr == nil {
		synced.Status, synced.Reason, synced.Message = metav1.ConditionTrue, v1alpha1.ReasonSynced, "The spec is written to ZeroRay."
		t := metav1.NewTime(r.now())
		*st.LastSyncTime = &t
		ok, reason, msg := r.kind.Ready(obj, cur, p)
		ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, reason, msg
		if ok {
			ready.Status = metav1.ConditionTrue
		}
		r.Metrics.Reconciles.WithLabelValues(r.kind.Kind(), "synced").Inc()
	} else {
		synced.Status, synced.Reason, synced.Message = metav1.ConditionFalse, cerr.Reason, cerr.Message
		ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, v1alpha1.ReasonNotSynced, "Synced is not true: "+cerr.Reason
		r.Metrics.Reconciles.WithLabelValues(r.kind.Kind(), cerr.Reason).Inc()
		log.Info("not synced", "reason", cerr.Reason, "detail", cerr.Message)
	}
	meta.SetStatusCondition(st.Conditions, synced)
	meta.SetStatusCondition(st.Conditions, ready)
	if err := r.Client.Status().Patch(ctx, obj, client.MergeFrom(before)); err != nil {
		return ctrl.Result{}, err
	}
	r.emitIfChanged(obj, prevSynced, synced)
	r.emitIfChanged(obj, prevReady, ready)
	if exp, due := r.Tokens.ExpiryWarning(r.kind.Role(), r.now()); due {
		// Once per token and day, on the object that noticed it.
		r.Recorder.Eventf(obj, nil, "Warning", v1alpha1.EventTokenExpiring, "Reconcile",
			"The operator's %s API token expires at %s; rotate its Secret.", r.kind.Role(), exp.UTC().Format(time.RFC3339))
		log.Warn("API token expires soon", "role", string(r.kind.Role()), "expires_at", exp.UTC().Format(time.RFC3339))
	}
	return r.result(cerr, p)
}

// result is the requeue of a reconcile that ended with cerr.
func (r *Reconciler) result(cerr *condError, p *plan) (ctrl.Result, error) {
	resync := ctrl.Result{RequeueAfter: r.Settings.ResyncPeriod}
	switch {
	case cerr == nil && p != nil && p.RequeueAfter > 0:
		return ctrl.Result{RequeueAfter: min(p.RequeueAfter, r.Settings.ResyncPeriod)}, nil
	case cerr == nil:
		return resync, nil
	case cerr.NoToken && r.Settings.Tokens.RefreshInterval > 0:
		// Try again once the token Secret may have been read again.
		return ctrl.Result{RequeueAfter: r.Settings.Tokens.RefreshInterval}, nil
	case cerr.RetryAfter > 0:
		// Retry-After is honoured, but never beyond the resync period.
		return ctrl.Result{RequeueAfter: min(cerr.RetryAfter, r.Settings.ResyncPeriod)}, nil
	case cerr.Retry:
		return ctrl.Result{}, cerr
	default:
		return resync, nil
	}
}

// noteUnsupported records or forgets the object's last ServerUnsupported
// attempt.
func (r *Reconciler) noteUnsupported(obj client.Object, cerr *condError) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case cerr != nil && cerr.throttled:
	case cerr != nil && cerr.Reason == v1alpha1.ReasonServerUnsupported:
		if r.unsupported == nil {
			r.unsupported = map[string]unsupportedMark{}
		}
		r.unsupported[objectKey(obj)] = unsupportedMark{generation: obj.GetGeneration(), at: r.now(), message: cerr.Message}
	default:
		delete(r.unsupported, objectKey(obj))
	}
}

// throttledUnsupported returns the last ServerUnsupported of this
// generation while the resync period since that attempt has not passed.
func (r *Reconciler) throttledUnsupported(obj client.Object) *condError {
	r.mu.Lock()
	defer r.mu.Unlock()
	m, ok := r.unsupported[objectKey(obj)]
	if !ok || m.generation != obj.GetGeneration() || r.now().Sub(m.at) >= r.Settings.ResyncPeriod {
		return nil
	}
	return &condError{Reason: v1alpha1.ReasonServerUnsupported, Message: m.message, throttled: true}
}

// ensureFinalizer adds the finalizer before the first write (ADR-0085
// decision 6). It runs only once the token check and the plan succeeded, so
// an object that the operator cannot write never gets a finalizer that
// only a write could remove. before is refreshed, because the update
// changes the resourceVersion. A conflict is a silent requeue.
func (r *Reconciler) ensureFinalizer(ctx context.Context, obj client.Object, before *client.Object) *condError {
	if controllerutil.ContainsFinalizer(obj, v1alpha1.Finalizer) {
		return nil
	}
	controllerutil.AddFinalizer(obj, v1alpha1.Finalizer)
	if err := r.Client.Update(ctx, obj); err != nil {
		if apierrors.IsConflict(err) {
			// A stale copy (another writer, or the cache lagging behind):
			// a silent requeue, not an ApiError condition.
			return &condError{Reason: v1alpha1.ReasonAPIError, Message: "add the finalizer: " + err.Error(), stale: true}
		}
		return &condError{Reason: v1alpha1.ReasonAPIError, Message: "add the finalizer: " + err.Error(), Retry: true}
	}
	*before = obj.DeepCopyObject().(client.Object)
	return nil
}

// conditionCopy returns a copy of a condition, because SetStatusCondition
// changes the slice element that FindStatusCondition points to.
func conditionCopy(conds []metav1.Condition, typ string) *metav1.Condition {
	c := meta.FindStatusCondition(conds, typ)
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}

func (r *Reconciler) emitIfChanged(obj client.Object, prev *metav1.Condition, cur metav1.Condition) {
	if prev != nil && prev.Status == cur.Status && prev.Reason == cur.Reason && prev.Message == cur.Message {
		return
	}
	typ := "Normal"
	if cur.Status != metav1.ConditionTrue {
		typ = "Warning"
	}
	r.Recorder.Eventf(obj, nil, typ, cur.Reason, "Reconcile", "%s: %s", cur.Type, cur.Message)
}

// sync makes the Admin API resource match the spec.
func (r *Reconciler) sync(ctx context.Context, obj client.Object, st commonStatus, before *client.Object, log *slog.Logger) (*plan, object, *condError) {
	role := r.kind.Role()
	if !r.Tokens.Has(role) {
		return nil, nil, &condError{Reason: v1alpha1.ReasonForbidden, NoToken: true,
			Message: fmt.Sprintf("the operator has no %s API token, so %s objects are not written", role, r.kind.Kind())}
	}
	gen := obj.GetGeneration()
	// After ServerUnsupported, try again only at the next spec change or
	// periodic resync (ADR-0085 decision 6).
	if c := r.throttledUnsupported(obj); c != nil {
		return nil, nil, c
	}
	p, cerr := r.kind.Plan(ctx, r, obj)
	if cerr != nil {
		return nil, nil, cerr
	}
	if p.Withdrawn != nil {
		return nil, nil, r.withdrawAssignment(ctx, obj, st, p)
	}
	if c := r.ensureFinalizer(ctx, obj, before); c != nil {
		return nil, nil, c
	}
	wasSynced := false
	if c := meta.FindStatusCondition(*st.Conditions, v1alpha1.ConditionSynced); c != nil &&
		c.Status == metav1.ConditionTrue && c.ObservedGeneration == gen && *st.ObservedGeneration == gen {
		wasSynced = true
	}

	cur, etag, created, cerr := r.locate(ctx, obj, st, p, log)
	if cerr != nil {
		return nil, nil, cerr
	}
	coll := r.kind.Collection()
	if !created {
		for attempt := 0; ; attempt++ {
			if attempt == maxWriteAttempts {
				return nil, nil, &condError{Reason: v1alpha1.ReasonAPIError, Message: "the resource kept changing concurrently (412)", Retry: true}
			}
			switch r.ownershipOf(obj, cur) {
			case claimedElsewhere:
				tool, id, _ := markerOf(cur)
				return nil, nil, condf(v1alpha1.ReasonOwnershipConflict,
					"resource %s is managed by %q with id %q; the operator does not write it", *st.ID, tool, id)
			case unmarked, ownedByUs:
				// unmarked: this CR's own resource (its ID is in
				// .status.id) or one handed over through the allowlist;
				// the marker is put back as drift.
			}
			for _, k := range p.Immutable {
				dv, _ := getPath(p.Body, k)
				if cv, ok := getPath(cur, k); ok && !jsonEqual(dv, cv) {
					return nil, nil, condf(v1alpha1.ReasonInvalidSpec, "%s is immutable and the resource has %v", k, cv)
				}
			}
			body := object{}
			for k, v := range p.Body {
				if !slices.Contains(p.Immutable, k) {
					body[k] = v
				}
			}
			patch, paths := diff(body, cur, "")
			if r.ownershipOf(obj, cur) != ownedByUs {
				patch["managed_by"] = r.marker(obj)
				paths = append(paths, "managed_by")
			}
			r.secretsToSend(obj, p, cur, patch)
			if len(patch) == 0 {
				break
			}
			resp, newETag, err := r.API.Patch(ctx, r.kind.Role(), coll, *st.ID, etag, patch)
			if statusOf(err) == http.StatusPreconditionFailed {
				// A concurrent change: read again, which runs the
				// ownership check again (ADR-0085 decision 6).
				cur, etag, err = r.API.Get(ctx, role, coll, *st.ID)
				if err != nil {
					return nil, nil, apiCond(err, "read after 412")
				}
				continue
			}
			if err != nil {
				return nil, nil, apiCond(err, "update")
			}
			cur, etag = resp, newETag
			*st.ETag = etag
			if r.ownershipOf(obj, cur) != ownedByUs {
				return nil, nil, condf(v1alpha1.ReasonServerUnsupported,
					"the update response does not carry the managed_by marker the operator sent; the Admin API does not support it (admin.yaml 1.1.0)")
			}
			if wasSynced && len(paths) > 0 {
				r.Recorder.Eventf(obj, nil, "Normal", v1alpha1.EventDriftCorrected, "Update",
					"Corrected changes made outside the operator: %s", strings.Join(paths, ", "))
				r.Metrics.DriftCorrections.WithLabelValues(r.kind.Kind()).Inc()
				log.Info("drift corrected", "resource_id", *st.ID, "paths", strings.Join(paths, ","))
			}
			break
		}
	}
	*st.ETag = etag
	p.WasSynced = wasSynced
	cur, etag, cerr = r.kind.AfterSync(ctx, r, obj, p, cur, etag)
	if cerr != nil {
		return nil, nil, cerr
	}
	*st.ETag = etag
	r.kind.Observe(obj, cur, p)
	return p, cur, nil
}

// secretsToSend adds the write-only values to the patch that must be sent:
// those whose Secret changed since the last send (uid or resourceVersion)
// or whose *_set member is false (ADR-0085 decision 6). No value or hash is
// stored.
func (r *Reconciler) secretsToSend(obj client.Object, p *plan, cur object, patch object) {
	sent := versionsOf(obj)
	for path, sv := range p.Secrets {
		resend := sent[path] != sv.Version
		if sv.SetFlag != "" {
			if v, ok := getPath(cur, sv.SetFlag); ok && v == false {
				resend = true
			}
		}
		if resend {
			setPath(patch, path, sv.Value)
		}
	}
}

func versionsOf(obj client.Object) map[string]v1alpha1.ValuesFromVersion {
	if a, ok := obj.(*v1alpha1.Application); ok {
		return a.Status.ValuesFromVersions
	}
	return nil
}

// locate finds or creates the resource of obj and returns it with its
// ETag; created is true when this reconcile created it from the plan.
func (r *Reconciler) locate(ctx context.Context, obj client.Object, st commonStatus, p *plan, log *slog.Logger) (object, string, bool, *condError) {
	role, coll := r.kind.Role(), r.kind.Collection()
	adoptID := obj.GetAnnotations()[v1alpha1.AnnotationAdoptID]
	if *st.ID != "" {
		if adoptID != "" && adoptID != *st.ID {
			return nil, "", false, condf(v1alpha1.ReasonOwnershipConflict,
				"annotation %s names %s, but this object already manages %s; remove the annotation", v1alpha1.AnnotationAdoptID, adoptID, *st.ID)
		}
		cur, etag, err := r.API.Get(ctx, role, coll, *st.ID)
		if err == nil {
			return cur, etag, false, nil
		}
		if statusOf(err) != http.StatusNotFound {
			return nil, "", false, apiCond(err, "read")
		}
		// Deleted outside the operator: create it again (drift).
		log.Info("resource deleted outside the operator; creating it again", "resource_id", *st.ID)
		*st.ID, *st.ETag = "", ""
	}
	if adoptID != "" {
		return r.adopt(ctx, obj, st, adoptID, log)
	}

	// Pre-create lookup with a client-side marker check (ADR-0085
	// decision 6).
	items, err := r.API.List(ctx, role, coll, v1alpha1.ManagedByTool, r.markerID(obj))
	if err != nil {
		return nil, "", false, apiCond(err, "list")
	}
	var matches []object
	foreign := 0
	for _, it := range items {
		if r.ownershipOf(obj, it) == ownedByUs {
			matches = append(matches, it)
		} else {
			foreign++
		}
	}
	if foreign > 0 {
		return nil, "", false, condf(v1alpha1.ReasonServerUnsupported,
			"the Admin API ignored the managed_by filters (%d foreign items); it does not support the marker (admin.yaml 1.1.0), so nothing is written", foreign)
	}
	if len(matches) > 1 {
		return nil, "", false, condf(v1alpha1.ReasonOwnershipConflict, "%d resources carry this object's marker %q", len(matches), r.markerID(obj))
	}
	if len(matches) == 1 {
		id, _ := matches[0]["id"].(string)
		*st.ID = id
		log.Info("adopted resource carrying this object's marker", "resource_id", id)
		cur, etag, err := r.API.Get(ctx, role, coll, id)
		if err != nil {
			return nil, "", false, apiCond(err, "read")
		}
		return cur, etag, false, nil
	}

	body := withoutNulls(p.Body)
	for path, sv := range p.Secrets {
		setPath(body, path, sv.Value)
	}
	body["managed_by"] = r.marker(obj)
	cur, etag, err := r.API.Create(ctx, role, coll, body)
	if err != nil {
		return nil, "", false, apiCond(err, "create")
	}
	id, _ := cur["id"].(string)
	*st.ID, *st.ETag = id, etag
	if a, ok := obj.(*v1alpha1.Application); ok {
		a.Status.ValuesFromVersions = p.Versions
	}
	log.Info("created", "resource_id", id)
	if r.ownershipOf(obj, cur) != ownedByUs {
		// The ID is kept, so the resource is never orphaned or created
		// twice (ADR-0085 decision 6).
		return nil, "", false, condf(v1alpha1.ReasonServerUnsupported,
			"the create response does not carry the managed_by marker the operator sent; the Admin API does not support it (admin.yaml 1.1.0)")
	}
	return cur, etag, true, nil
}

// adopt handles the annotation zeroray.io/adopt-id: only an ID that the
// operator configuration lists for this object, and only a resource without
// a marker or marked for this object (ADR-0085 decision 6, case 2).
func (r *Reconciler) adopt(ctx context.Context, obj client.Object, st commonStatus, id string, log *slog.Logger) (object, string, bool, *condError) {
	allowed := false
	for _, a := range r.Settings.Adoption {
		if a.ID == id && a.Kind == r.kind.Kind() && a.Namespace == obj.GetNamespace() && a.Name == obj.GetName() {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, "", false, condf(v1alpha1.ReasonOwnershipConflict,
			"annotation %s names %s, which the operator configuration does not list for this object; nothing is written", v1alpha1.AnnotationAdoptID, id)
	}
	cur, etag, err := r.API.Get(ctx, r.kind.Role(), r.kind.Collection(), id)
	if err != nil {
		return nil, "", false, apiCond(err, "read the resource to adopt")
	}
	if r.ownershipOf(obj, cur) == claimedElsewhere {
		tool, mid, _ := markerOf(cur)
		return nil, "", false, condf(v1alpha1.ReasonOwnershipConflict,
			"resource %s is managed by %q with id %q; hand it over through its marker first", id, tool, mid)
	}
	*st.ID = id
	log.Info("adopting resource listed in the operator configuration", "resource_id", id)
	return cur, etag, false, nil
}

// finalize deletes the resource, or clears its marker with Retain, then
// removes the finalizer (ADR-0085 decision 6).
func (r *Reconciler) finalize(ctx context.Context, obj client.Object, log *slog.Logger) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(obj, v1alpha1.Finalizer) {
		return ctrl.Result{}, nil
	}
	st := r.kind.Status(obj)
	role, coll := r.kind.Role(), r.kind.Collection()
	fail := func(c *condError) (ctrl.Result, error) {
		if err := r.setDeletingCondition(ctx, obj, st, c); err != nil {
			return ctrl.Result{}, err
		}
		switch {
		case c.NoToken && r.Settings.Tokens.RefreshInterval > 0:
			return ctrl.Result{RequeueAfter: r.Settings.Tokens.RefreshInterval}, nil
		case c.RetryAfter > 0:
			return ctrl.Result{RequeueAfter: min(c.RetryAfter, r.Settings.ResyncPeriod)}, nil
		default:
			// Deleting: back off with the rate limiter.
			return ctrl.Result{}, c
		}
	}
	if !r.Tokens.Has(role) {
		if *st.ID == "" {
			// Without its token the operator never wrote this object (the
			// finalizer comes after the token check), so nothing is left
			// to release; the finalizer goes, so the object can be deleted.
			log.Warn("no API token and no recorded resource ID; removing the finalizer without a lookup", "role", string(role))
			r.Recorder.Eventf(obj, nil, "Warning", v1alpha1.ReasonForbidden, "Delete",
				"The operator has no %s API token and no resource ID is recorded; the finalizer is removed without looking the resource up in ZeroRay.", role)
			return r.removeFinalizer(ctx, obj)
		}
		return fail(&condError{Reason: v1alpha1.ReasonForbidden, NoToken: true,
			Message: fmt.Sprintf("the operator has no %s API token to delete resource %s; restore the token or remove the finalizer by hand", role, *st.ID)})
	}
	if h, ok := r.kind.(releaseHook); ok {
		if c := h.BeforeRelease(ctx, r, obj); c != nil {
			return fail(c)
		}
	}
	ids := []string{}
	if *st.ID != "" {
		ids = append(ids, *st.ID)
	} else {
		// The operator may have crashed before it recorded the ID: look
		// the resource up with the checked marker list.
		items, err := r.API.List(ctx, role, coll, v1alpha1.ManagedByTool, r.markerID(obj))
		if err != nil {
			return fail(apiCond(err, "list"))
		}
		for _, it := range items {
			if r.ownershipOf(obj, it) == ownedByUs {
				id, _ := it["id"].(string)
				ids = append(ids, id)
			}
		}
	}
	retain := obj.GetAnnotations()[v1alpha1.AnnotationDeletionPolicy] == v1alpha1.DeletionPolicyRetain
	var conflicts []string
	for _, id := range ids {
		conflict, c := r.release(ctx, obj, id, retain, log)
		if c != nil {
			return fail(c)
		}
		if conflict != "" {
			conflicts = append(conflicts, conflict)
		}
	}
	if len(conflicts) > 0 {
		// The status says why the resource was left behind before the
		// object goes away (ADR-0085 decision 6).
		c := condf(v1alpha1.ReasonOwnershipConflict, "%s", strings.Join(conflicts, "; "))
		if err := r.setDeletingCondition(ctx, obj, st, c); err != nil {
			return ctrl.Result{}, err
		}
	}
	return r.removeFinalizer(ctx, obj)
}

func (r *Reconciler) removeFinalizer(ctx context.Context, obj client.Object) (ctrl.Result, error) {
	controllerutil.RemoveFinalizer(obj, v1alpha1.Finalizer)
	if err := r.Client.Update(ctx, obj); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	r.mu.Lock()
	delete(r.unsupported, objectKey(obj))
	r.mu.Unlock()
	return ctrl.Result{}, nil
}

// setDeletingCondition sets Synced=False with c on an object being deleted.
func (r *Reconciler) setDeletingCondition(ctx context.Context, obj client.Object, st commonStatus, c *condError) error {
	before := obj.DeepCopyObject().(client.Object)
	cond := metav1.Condition{Type: v1alpha1.ConditionSynced, Status: metav1.ConditionFalse,
		Reason: c.Reason, Message: "deleting: " + c.Message, ObservedGeneration: obj.GetGeneration(),
		LastTransitionTime: metav1.NewTime(r.now())}
	prev := conditionCopy(*st.Conditions, v1alpha1.ConditionSynced)
	meta.SetStatusCondition(st.Conditions, cond)
	if err := r.Client.Status().Patch(ctx, obj, client.MergeFrom(before)); err != nil {
		return err
	}
	r.emitIfChanged(obj, prev, cond)
	return nil
}

// release deletes one resource, or clears its marker, after a fresh read
// and marker check; a 412 is never retried blindly. conflict is non-empty
// when the resource no longer carries this object's marker and was left
// alone.
func (r *Reconciler) release(ctx context.Context, obj client.Object, id string, retain bool, log *slog.Logger) (string, *condError) {
	role, coll, kind := r.kind.Role(), r.kind.Collection(), r.kind.Kind()
	for range maxWriteAttempts {
		cur, etag, err := r.API.Get(ctx, role, coll, id)
		if statusOf(err) == http.StatusNotFound {
			return "", nil
		}
		if err != nil {
			return "", apiCond(err, "read before delete")
		}
		if own := r.ownershipOf(obj, cur); own != ownedByUs {
			// Someone took the resource over or cleared the marker: never
			// delete or clear it; release it (ADR-0085 decision 6).
			tool, mid, _ := markerOf(cur)
			reason := releaseClaimedElsewhere
			if own == unmarked {
				reason = releaseMarkerCleared
			}
			r.Metrics.Released.WithLabelValues(kind, reason).Inc()
			log.Warn("resource no longer carries this object's marker; leaving it in ZeroRay",
				"resource_id", id, "marker_tool", tool, "marker_id", mid)
			msg := fmt.Sprintf("Resource %s is no longer marked for this object (tool %q, id %q); it is left in ZeroRay and the finalizer is removed.", id, tool, mid)
			r.Recorder.Eventf(obj, nil, "Warning", v1alpha1.ReasonOwnershipConflict, "Delete", "%s", msg)
			return msg, nil
		}
		if retain {
			_, _, err = r.API.Patch(ctx, role, coll, id, etag, object{"managed_by": nil})
		} else {
			err = r.API.Delete(ctx, role, coll, id, etag)
		}
		switch statusOf(err) {
		case http.StatusPreconditionFailed:
			continue
		case http.StatusNotFound:
			return "", nil
		}
		if err != nil {
			return "", apiCond(err, "delete")
		}
		if retain {
			r.Metrics.Released.WithLabelValues(kind, releaseRetained).Inc()
			log.Info("marker cleared (deletion policy Retain); the resource stays in ZeroRay", "resource_id", id)
			r.Recorder.Eventf(obj, nil, "Normal", v1alpha1.EventResourceReleased, "Delete",
				"Resource %s stays in ZeroRay without the operator's marker (deletion policy Retain).", id)
		} else {
			log.Info("deleted", "resource_id", id)
		}
		return "", nil
	}
	return "", &condError{Reason: v1alpha1.ReasonAPIError, Message: "the resource kept changing concurrently (412)", Retry: true}
}

var _ runtime.Object = (*v1alpha1.Application)(nil)
