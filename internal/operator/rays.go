package operator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/zerorayhq/zeroray/api/gen/go/crd/v1alpha1"
)

// In-cluster rays of a RayGroup (spec.rays, ADR-0085 decision 3.4): a
// StatefulSet with one identity volume per ray and its headless Service,
// one single-use ray enrollment token per ordinal without an enrolled ray,
// kept only in the Secret <name>-ray-enrollment under the key <pod name>
// (<pod name>.token once the group is pinned, with the token's CA
// fingerprints under <pod name>.ca-fingerprints; ADR-0094), and a
// NetworkPolicy that limits the rays' egress. The operator matches an
// enrolled ray to its ordinal by the token it issued for that ordinal
// (used_by), the ray's group and its reported host name, never by the key
// name. Tokens never appear in logs, events or the status.

const (
	rayContainerName = "ray"
	// rayStateVolume is the volumeClaimTemplate; its PVCs are
	// state-<StatefulSet>-<ordinal>.
	rayStateVolume = "state"
	// rayStateDir is the ray image's state directory (cmd/ray).
	rayStateDir       = "/var/lib/zeroray/ray"
	rayEnrollmentDir  = "/etc/zeroray/enrollment"
	rayDataPlaneCADir = "/etc/zeroray/dataplane-ca"
	// caFingerprintsKeySuffix follows the pod name in the enrollment
	// Secret's key that holds the CA fingerprints of the pod's token
	// (EnrollmentToken.ca_fingerprints, ADR-0094 decision 1.2).
	caFingerprintsKeySuffix = ".ca-fingerprints"
	// maxCAFingerprints is the maxItems of EnrollmentToken.ca_fingerprints.
	maxCAFingerprints = 2
	// pinnedTokenKeySuffix follows the pod name in the token's key once the
	// group is pinned: only a pod template that reads the fingerprints file
	// reads this key, so no pod of an older template can take a token
	// meant to be pinned.
	pinnedTokenKeySuffix = ".token"
	// caFingerprintsFileEnv is the _FILE form of the ray's
	// ZERORAY_ENROLLMENT_CA_FINGERPRINTS (cmd/ray).
	caFingerprintsFileEnv = "ZERORAY_ENROLLMENT_CA_FINGERPRINTS_FILE"
	defaultRayStorage     = "64Mi"
	annotationSpecHash    = v1alpha1.Group + "/spec-hash"
	annotationClaimHash   = v1alpha1.Group + "/storage-hash"
	// maxRayGroupNameWithRays keeps the StatefulSet name within 52
	// characters (<name>-ray), so its pods' controller-revision-hash label
	// and host names stay valid.
	maxRayGroupNameWithRays = 48
	// orphanTokenAge: an unused token of this RayGroup that no ordinal
	// records (the operator stopped between issuing and recording it) is
	// revoked once it is this old, which is far beyond any cache delay.
	orphanTokenAge = 2 * time.Minute
	// tokenDescriptionPrefix starts the description of every token the
	// operator issues (no secret: namespace, pod name and RayGroup UID).
	tokenDescriptionPrefix = "kubernetes-operator: in-cluster ray " //nolint:gosec // a description, not a credential
	// onlinePollInterval is how often a RayGroup whose rays are all online
	// is checked again, so that a ray that goes offline shows in
	// status.rays and Ready (capped at the resync period).
	onlinePollInterval = 5 * time.Minute
	// rayTerminationGrace leaves the ray its default drain timeout (30s).
	rayTerminationGrace = 45
	rayStateOnline      = "online"
	rayStateRevoked     = "revoked"
	rayStateEnrolling   = "enrolling"
	rayStatePending     = "pending"
)

func rayStatefulSetName(rg *v1alpha1.RayGroup) string {
	return rg.Name + v1alpha1.RayStatefulSetSuffix
}

func raySecretName(rg *v1alpha1.RayGroup) string {
	return rg.Name + v1alpha1.RayEnrollmentSecretSuffix
}

func rayPodName(rg *v1alpha1.RayGroup, ordinal int64) string {
	return rayStatefulSetName(rg) + "-" + strconv.FormatInt(ordinal, 10)
}

func caFingerprintsKey(pod string) string {
	return pod + caFingerprintsKeySuffix
}

func rayPVCName(rg *v1alpha1.RayGroup, ordinal int64) string {
	return rayStateVolume + "-" + rayPodName(rg, ordinal)
}

// tokenDescription names the pod and the RayGroup's UID, so the operator
// finds exactly the tokens it issued for this RayGroup object (a RayGroup
// deleted and created again under the same name has a new UID).
func tokenDescription(rg *v1alpha1.RayGroup, pod string) string {
	return tokenDescriptionPrefix + rg.Namespace + "/" + pod + " (RayGroup " + string(rg.UID) + ")"
}

// tokenOrdinal returns the ordinal of a token that the operator issued for
// a pod of this RayGroup object; ok is false for any other token.
func tokenOrdinal(rg *v1alpha1.RayGroup, tok object) (int64, bool) {
	d, _ := tok["description"].(string)
	prefix := tokenDescriptionPrefix + rg.Namespace + "/" + rayStatefulSetName(rg) + "-"
	suffix := " (RayGroup " + string(rg.UID) + ")"
	if rg.UID == "" || !strings.HasPrefix(d, prefix) || !strings.HasSuffix(d, suffix) {
		return 0, false
	}
	mid := strings.TrimSuffix(strings.TrimPrefix(d, prefix), suffix)
	n, err := strconv.ParseInt(mid, 10, 64)
	if err != nil || n < 0 || strconv.FormatInt(n, 10) != mid {
		return 0, false
	}
	return n, true
}

func rayLabels(rg *v1alpha1.RayGroup) map[string]string {
	return map[string]string{
		"app.kubernetes.io/name":       "zeroray-ray",
		"app.kubernetes.io/instance":   rg.Name,
		"app.kubernetes.io/component":  "ray",
		"app.kubernetes.io/managed-by": "zeroray-operator",
		"app.kubernetes.io/part-of":    "zeroray",
		v1alpha1.LabelRayGroup:         rg.Name,
	}
}

func raySelector(rg *v1alpha1.RayGroup) map[string]string {
	return map[string]string{"app.kubernetes.io/name": "zeroray-ray", v1alpha1.LabelRayGroup: rg.Name}
}

func wantedRays(rg *v1alpha1.RayGroup) int64 {
	if rg.Spec.Rays == nil {
		return 0
	}
	return rg.Spec.Rays.Replicas
}

// rayRun carries one reconcile of the in-cluster rays.
type rayRun struct {
	r   *Reconciler
	rg  *v1alpha1.RayGroup
	log *slog.Logger
	// groupID is the ray group's resource ID; empty before the create.
	groupID string
	tokens  map[string]object
	rays    map[string]object
	// keys is the enrollment Secret's data as it must be written.
	keys          map[string][]byte
	secretChanged bool
	// issued are the tokens created in this run, revoked again when the
	// Secret cannot be written.
	issued []*v1alpha1.InClusterRayStatus
}

// reconcileRays makes the in-cluster rays match spec.rays after the ray
// group itself is synced; want overrides spec.rays.replicas (0 while the
// RayGroup is deleted). It sets requeue, because the Admin API has no
// watch: the poll interval while a ray is not online yet, otherwise
// onlinePollInterval while rays are wanted.
func (r *Reconciler) reconcileRays(ctx context.Context, rg *v1alpha1.RayGroup, want int64, requeue *time.Duration) *condError {
	if !r.Settings.Rays.Enabled {
		switch {
		case want > 0:
			return condf(v1alpha1.ReasonInvalidSpec,
				"in-cluster rays are switched off in this operator (operator.rays.enabled, chart value rays.enabled); remove spec.rays")
		case len(rg.Status.Rays) > 0:
			return condf(v1alpha1.ReasonInvalidSpec,
				"in-cluster rays are switched off in this operator (operator.rays.enabled), so the rays in status.rays cannot be removed; switch them on again until the rays are gone")
		}
		return nil
	}
	run := &rayRun{r: r, rg: rg, groupID: rg.Status.ID,
		log: r.Log.With("kind", KindRayGroup, "namespace", rg.Namespace, "name", rg.Name)}
	var sts *appsv1.StatefulSet
	if want > 0 {
		var c *condError
		if sts, c = r.desiredStatefulSet(rg, want); c != nil {
			return c
		}
		// Every object the rays need must be this RayGroup's before a token
		// is issued; load checks the enrollment Secret.
		if c := run.checkStorage(ctx, sts); c != nil {
			return c
		}
		if c := run.checkOwned(ctx); c != nil {
			return c
		}
	}
	if want == 0 && len(rg.Status.Rays) == 0 {
		// No rays wanted and none recorded: only remove what is left. The
		// tokens and rays are checked when there was something to remove,
		// and always while the RayGroup is deleted (a ray whose record was
		// lost must not outlive it).
		existed, waiting, c := run.deleteObjects(ctx)
		if c != nil {
			return c
		}
		if waiting {
			*requeue = r.Settings.Rays.PollInterval
		}
		hadSecret, c := run.deleteSecret(ctx)
		if c != nil || (!existed && !hadSecret && rg.DeletionTimestamp.IsZero()) {
			return c
		}
		return run.sweep(ctx, nil, 0)
	}
	if run.groupID == "" {
		return condf(v1alpha1.ReasonAPIError, "the ray group has no resource ID yet")
	}
	if c := run.load(ctx); c != nil {
		return c
	}
	records := map[int64]*v1alpha1.InClusterRayStatus{}
	for i := range rg.Status.Rays {
		rec := rg.Status.Rays[i]
		records[rec.Ordinal] = &rec
	}
	// 1. Ordinals that must run: accept enrolled rays, replace lost ones,
	// issue tokens, and write the Secret before any new pod starts.
	var c *condError
	for i := range want {
		rec := records[i]
		if rec == nil {
			rec = &v1alpha1.InClusterRayStatus{Ordinal: i}
			records[i] = rec
		}
		if c = run.ordinal(ctx, rec, records); c != nil {
			break
		}
	}
	for ord := range records {
		if ord >= want {
			pod := rayPodName(rg, ord)
			for _, k := range []string{pod, pod + pinnedTokenKeySuffix, caFingerprintsKey(pod)} {
				if _, ok := run.keys[k]; ok {
					delete(run.keys, k)
					run.secretChanged = true
				}
			}
		}
	}
	if sc := run.writeSecret(ctx, want); sc != nil {
		run.rollbackIssued(ctx, records)
		rg.Status.Rays = sortedRecords(records)
		return sc
	}
	rg.Status.Rays = sortedRecords(records)
	if c != nil {
		return c
	}
	// 2. The NetworkPolicy, the headless Service and the StatefulSet (scale
	// up or down).
	if want > 0 {
		if c := run.applyNetworkPolicy(ctx); c != nil {
			return c
		}
		if c := run.applyService(ctx); c != nil {
			return c
		}
		if run.pinned() {
			pinCAFingerprints(sts)
		}
		if c := run.applyStatefulSet(ctx, sts); c != nil {
			return c
		}
	} else {
		_, waiting, c := run.deleteObjects(ctx)
		if c != nil {
			return c
		}
		if waiting {
			*requeue = r.Settings.Rays.PollInterval
		}
	}
	// 3. Removed ordinals: revoke and delete their rays and tokens.
	for ord, rec := range records {
		if ord < want {
			continue
		}
		if c := run.retireOrdinal(ctx, rec, "scale-down"); c != nil {
			rg.Status.Rays = sortedRecords(records)
			return c
		}
		delete(records, ord)
	}
	rg.Status.Rays = sortedRecords(records)
	if c := run.sweep(ctx, records, want); c != nil {
		return c
	}
	if want == 0 {
		_, c := run.deleteSecret(ctx)
		return c
	}
	poll := onlinePollInterval
	for _, rec := range records {
		if rec.State != rayStateOnline {
			poll = r.Settings.Rays.PollInterval
		}
	}
	if *requeue <= 0 || poll < *requeue {
		*requeue = poll
	}
	return nil
}

func sortedRecords(records map[int64]*v1alpha1.InClusterRayStatus) []v1alpha1.InClusterRayStatus {
	out := make([]v1alpha1.InClusterRayStatus, 0, len(records))
	for _, rec := range records {
		out = append(out, *rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ordinal < out[j].Ordinal })
	if len(out) == 0 {
		return nil
	}
	return out
}

// load reads the group's tokens and rays and the enrollment Secret.
func (run *rayRun) load(ctx context.Context) *condError {
	toks, err := run.r.API.ListRayTokens(ctx, run.groupID)
	if err != nil {
		return apiCond(err, "list the ray group's enrollment tokens")
	}
	run.tokens = map[string]object{}
	for _, t := range toks {
		if id, _ := t["id"].(string); id != "" {
			run.tokens[id] = t
		}
	}
	rays, err := run.r.API.ListRays(ctx, run.groupID)
	if err != nil {
		return apiCond(err, "list the ray group's rays")
	}
	run.rays = map[string]object{}
	for _, ray := range rays {
		if id, _ := ray["id"].(string); id != "" {
			run.rays[id] = ray
		}
	}
	var sec corev1.Secret
	err = run.r.Client.Get(ctx, types.NamespacedName{Namespace: run.rg.Namespace, Name: raySecretName(run.rg)}, &sec)
	switch {
	case apierrors.IsNotFound(err):
		run.keys = map[string][]byte{}
	case err != nil:
		return &condError{Reason: v1alpha1.ReasonAPIError, Message: "read the enrollment Secret: " + err.Error(), Retry: true}
	default:
		if !ownedBy(&sec, run.rg) {
			return condf(v1alpha1.ReasonOwnershipConflict, "Secret %s exists and is not owned by this RayGroup", sec.Name)
		}
		run.keys = map[string][]byte{}
		for k, v := range sec.Data {
			run.keys[k] = v
		}
	}
	return nil
}

func ownedBy(o metav1.Object, rg *v1alpha1.RayGroup) bool {
	ref := metav1.GetControllerOf(o)
	return ref != nil && ref.UID == rg.UID
}

func rayState(ray object) string {
	s, _ := ray["state"].(string)
	return s
}

// pvcUID is the uid of an ordinal's identity volume, empty while it does
// not exist.
func (run *rayRun) pvcUID(ctx context.Context, ordinal int64) (string, *condError) {
	var pvc corev1.PersistentVolumeClaim
	err := run.r.Reader.Get(ctx, types.NamespacedName{Namespace: run.rg.Namespace, Name: rayPVCName(run.rg, ordinal)}, &pvc)
	switch {
	case apierrors.IsNotFound(err):
		return "", nil
	case err != nil:
		return "", &condError{Reason: v1alpha1.ReasonAPIError, Message: "read the identity volume: " + err.Error(), Retry: true}
	}
	if !pvc.DeletionTimestamp.IsZero() {
		return "", nil
	}
	return string(pvc.UID), nil
}

// ordinal brings one ordinal that must run to an accepted ray or an
// outstanding token.
func (run *rayRun) ordinal(ctx context.Context, rec *v1alpha1.InClusterRayStatus, records map[int64]*v1alpha1.InClusterRayStatus) *condError {
	rg := run.rg
	pod := rayPodName(rg, rec.Ordinal)
	rec.Pod = pod
	volume, c := run.pvcUID(ctx, rec.Ordinal)
	if c != nil {
		return c
	}
	if rec.RayID != "" {
		ray := run.rays[rec.RayID]
		reason := ""
		switch {
		case ray == nil:
			reason = "the ray was deleted in ZeroRay"
		case rayState(ray) == rayStateRevoked:
			reason = "the ray was revoked in ZeroRay"
		case volume != "" && rec.VolumeUID != "" && volume != rec.VolumeUID:
			// The old identity is gone with its volume: revoke it before a
			// new enrollment, so the ordinal never has two live rays.
			reason = "the identity volume of pod " + pod + " was replaced"
		}
		if reason == "" {
			if rec.VolumeUID == "" {
				rec.VolumeUID = volume
			}
			rec.State = rayState(ray)
			run.setKey(run.tokenKey(pod), nil)
			return nil
		}
		if ray != nil {
			if c := run.retireRay(ctx, rec.RayID, reason); c != nil {
				return c
			}
		}
		run.r.Recorder.Eventf(rg, nil, "Normal", v1alpha1.EventRayRevoked, "Reconcile",
			"Ray %s of pod %s is replaced: %s; a new enrollment token is issued.", rec.RayID, pod, reason)
		run.log.Info("in-cluster ray replaced", "ray_id", rec.RayID, "pod", pod, "reason", reason)
		rec.RayID, rec.VolumeUID, rec.State = "", "", ""
	}
	// A used token that the operator issued for this pod but no ordinal
	// records, whose ray is live, is checked like a recorded one, even when
	// another token is recorded: the status write that recorded it may have
	// been lost (a crash, a stale cache) and a second token issued, or the
	// token may have been used just as it was replaced. The pod holds only
	// one identity, so its live ray is accepted or rejected here and never
	// left unmanaged.
	if accepted, c := run.adoptUnrecorded(ctx, rec, records, volume); c != nil || accepted {
		return c
	}
	if rec.TokenID != "" {
		tok := run.tokens[rec.TokenID]
		state, _ := tok["state"].(string)
		switch {
		case tok != nil && state == "used":
			accepted, c := run.accept(ctx, rec, tok, volume)
			if c != nil || accepted {
				return c
			}
		case tok != nil && state == "active" && run.r.now().Before(tokenExpiry(tok)) && len(run.keys[run.tokenKey(pod)]) > 0:
			rec.State = rayStateEnrolling
			return nil
		case tok != nil && state == "active":
			// Expired by its time, or its key is gone from the Secret: the
			// pod cannot use it, so it is revoked and replaced.
			if c := run.deleteToken(ctx, rec.TokenID); c != nil {
				return c
			}
			run.log.Info("enrollment token replaced", "token_id", rec.TokenID, "pod", pod)
		default:
			// Expired, revoked or gone: replaced (ADR-0085 decision 3.4).
			run.log.Info("enrollment token replaced", "token_id", rec.TokenID, "pod", pod, "token_state", state)
		}
		rec.TokenID, rec.TokenExpiresAt = "", nil
	}
	return run.issue(ctx, rec)
}

func tokenExpiry(tok object) time.Time {
	s, _ := tok["expires_at"].(string)
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// adoptUnrecorded checks the live rays that enrolled with unrecorded tokens
// of this ordinal's pod, newest first. The pod holds one identity, the one
// it enrolled last, so the newest identity wins by token created_at: when
// the ordinal's recorded token is newer and its ray is live, the older
// unrecorded ray is revoked and deleted and the recorded token is checked
// as usual. Otherwise the first unrecorded ray that matches is accepted
// and the ordinal's recorded token (or the ray it brought) is revoked; one
// that does not match is revoked and deleted by accept. Every retired
// identity gets a RayRevoked Event.
func (run *rayRun) adoptUnrecorded(ctx context.Context, rec *v1alpha1.InClusterRayStatus,
	records map[int64]*v1alpha1.InClusterRayStatus, volume string,
) (bool, *condError) {
	for {
		id := run.unrecordedUsedToken(rec.Pod, records)
		if id == "" {
			return false, nil
		}
		tok := run.tokens[id]
		by, _ := tok["used_by"].(string)
		if newer := run.newerRecordedRay(rec, tok); newer != "" {
			if c := run.retireRay(ctx, by, "an older identity of pod "+rec.Pod+"; ray "+newer+" enrolled later"); c != nil {
				return false, c
			}
			delete(run.rays, by)
			run.r.Recorder.Eventf(run.rg, nil, "Normal", v1alpha1.EventRayRevoked, "Reconcile",
				"Ray %s of pod %s, enrolled with an unrecorded token, was revoked and deleted: ray %s enrolled later for the pod.", by, rec.Pod, newer)
			run.log.Info("older in-cluster ray of an unrecorded token revoked and deleted", "ray_id", by, "token_id", id, "newer_ray_id", newer, "pod", rec.Pod)
			continue
		}
		prevToken, prevExpiry := rec.TokenID, rec.TokenExpiresAt
		rec.TokenID = id
		accepted, c := run.accept(ctx, rec, tok, volume)
		if c != nil {
			rec.TokenID, rec.TokenExpiresAt = prevToken, prevExpiry
			return false, c
		}
		if !accepted {
			rec.TokenID, rec.TokenExpiresAt = prevToken, prevExpiry
			delete(run.rays, by)
			continue
		}
		run.log.Info("in-cluster ray adopted from an unrecorded enrollment token", "token_id", id, "ray_id", by, "pod", rec.Pod)
		if prevToken == "" {
			return true, nil
		}
		// The recorded token is not needed any more: revoked while unused;
		// a ray that used it as well (a second identity of the same pod) is
		// revoked and deleted.
		prev := run.tokens[prevToken]
		state, _ := prev["state"].(string)
		prevBy, _ := prev["used_by"].(string)
		switch {
		case state == "active":
			if c := run.deleteToken(ctx, prevToken); c != nil {
				return true, c
			}
		case state == "used" && prevBy != "" && prevBy != by && run.rays[prevBy] != nil:
			if c := run.retireRay(ctx, prevBy, "a second ray enrolled for pod "+rec.Pod); c != nil {
				return true, c
			}
			run.r.Recorder.Eventf(run.rg, nil, "Normal", v1alpha1.EventRayRevoked, "Reconcile",
				"Ray %s of pod %s was revoked and deleted: ray %s enrolled later for the pod.", prevBy, rec.Pod, by)
			run.log.Info("second in-cluster ray of a pod revoked and deleted", "ray_id", prevBy, "kept_ray_id", by, "pod", rec.Pod)
		}
		return true, nil
	}
}

// newerRecordedRay returns the live ray that used the ordinal's recorded
// token when that token was created after tok, so it is the pod's newer
// identity; otherwise "".
func (run *rayRun) newerRecordedRay(rec *v1alpha1.InClusterRayStatus, tok object) string {
	if rec.TokenID == "" {
		return ""
	}
	prev := run.tokens[rec.TokenID]
	state, _ := prev["state"].(string)
	prevBy, _ := prev["used_by"].(string)
	by, _ := tok["used_by"].(string)
	if state != "used" || prevBy == "" || prevBy == by {
		return ""
	}
	ray := run.rays[prevBy]
	if ray == nil || rayState(ray) == rayStateRevoked {
		return ""
	}
	// Only a newer identity that accept would take counts: same group,
	// enrolled under the pod's hostname. A leaked newer token used from
	// elsewhere must not cost the pod its real identity.
	group, _ := ray["ray_group_id"].(string)
	host, _ := ray["hostname"].(string)
	if !strings.EqualFold(group, run.groupID) || host != rec.Pod {
		return ""
	}
	pt, pok := tokenCreated(prev)
	t, ok := tokenCreated(tok)
	if !pok || !ok || !pt.After(t) {
		return ""
	}
	return prevBy
}

// tokenCreated is a token's created_at.
func tokenCreated(tok object) (time.Time, bool) {
	s, _ := tok["created_at"].(string)
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

// unrecordedUsedToken returns a used token that the operator issued for pod
// and that no ordinal records, whose ray is live.
func (run *rayRun) unrecordedUsedToken(pod string, records map[int64]*v1alpha1.InClusterRayStatus) string {
	recorded := map[string]bool{}
	for _, rec := range records {
		recorded[rec.TokenID], recorded[rec.RayID] = true, true
	}
	desc := tokenDescription(run.rg, pod)
	best, bestAt := "", ""
	for id, tok := range run.tokens {
		d, _ := tok["description"].(string)
		st, _ := tok["state"].(string)
		by, _ := tok["used_by"].(string)
		if d != desc || st != "used" || by == "" || recorded[id] || recorded[by] {
			continue
		}
		if ray := run.rays[by]; ray == nil || rayState(ray) == rayStateRevoked {
			continue
		}
		if at, _ := tok["created_at"].(string); at > bestAt {
			best, bestAt = id, at
		}
	}
	return best
}

// accept checks the ray that used an ordinal's token (ADR-0085 decision
// 3.4): it is accepted only if it belongs to the group and reports the
// ordinal's pod name as its host name. Otherwise it is revoked and deleted,
// a warning Event is emitted, and accepted is false (a new token follows).
func (run *rayRun) accept(ctx context.Context, rec *v1alpha1.InClusterRayStatus, tok object, volume string) (bool, *condError) {
	rg, pod := run.rg, rec.Pod
	rayID, _ := tok["used_by"].(string)
	ray := run.rays[rayID]
	if ray == nil && rayID != "" {
		// Not in the group's list: read it, it may be in another group.
		got, _, err := run.r.API.GetRay(ctx, rayID)
		switch {
		case statusOf(err) == http.StatusNotFound:
		case err != nil:
			return false, apiCond(err, "read the enrolled ray")
		default:
			ray = got
		}
	}
	if ray == nil {
		run.log.Info("the ray that used the enrollment token is gone; issuing a new token", "token_id", rec.TokenID, "pod", pod)
		return false, nil
	}
	group, _ := ray["ray_group_id"].(string)
	host, _ := ray["hostname"].(string)
	if strings.EqualFold(group, run.groupID) && host == pod && rayState(ray) != rayStateRevoked {
		rec.RayID, rec.VolumeUID, rec.State = rayID, volume, rayState(ray)
		rec.TokenID, rec.TokenExpiresAt = "", nil
		run.setKey(run.tokenKey(pod), nil)
		run.r.Recorder.Eventf(rg, nil, "Normal", v1alpha1.EventRayEnrolled, "Reconcile",
			"Ray %s enrolled for pod %s.", rayID, pod)
		run.log.Info("in-cluster ray enrolled", "ray_id", rayID, "pod", pod)
		return true, nil
	}
	if rayState(ray) != rayStateRevoked || group == run.groupID {
		if c := run.retireRay(ctx, rayID, "enrolled with the enrollment token of pod "+pod+" but does not match it"); c != nil {
			return false, c
		}
	}
	run.r.Recorder.Eventf(rg, nil, "Warning", v1alpha1.EventRayRejected, "Reconcile",
		"Ray %s used the enrollment token of pod %s but reports host name %q in group %s; it was revoked and deleted, and a new token is issued.",
		rayID, pod, truncate(host, 64), group)
	run.log.Warn("in-cluster ray rejected", "ray_id", rayID, "pod", pod, "reported_hostname", truncate(host, 64), "ray_group_id", group)
	return false, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// issue creates a token for the ordinal and puts it into the Secret's key.
func (run *rayRun) issue(ctx context.Context, rec *v1alpha1.InClusterRayStatus) *condError {
	lifetime := run.r.Settings.Rays.EnrollmentTokenLifetime
	if lifetime <= 0 {
		lifetime = time.Hour
	}
	tok, err := run.r.API.CreateRayToken(ctx, run.groupID, tokenDescription(run.rg, rec.Pod), lifetime)
	if err != nil {
		rec.State = rayStatePending
		return apiCond(err, "create an enrollment token")
	}
	id, _ := tok["id"].(string)
	value, _ := tok["token"].(string)
	if id == "" || value == "" {
		rec.State = rayStatePending
		return condf(v1alpha1.ReasonAPIError, "the enrollment token response has no id or token")
	}
	fps, ok := tokenCAFingerprints(tok)
	if !ok {
		// A ray given a malformed pin would refuse to start; the token is
		// revoked and the condition reports the faulty response.
		rec.State = rayStatePending
		// Each retry creates and revokes one token; the controller's
		// exponential backoff on the returned condition bounds that churn.
		if c := run.deleteToken(ctx, id); c != nil {
			run.log.Warn("cannot revoke an enrollment token with invalid CA fingerprints; it expires unused", "token_id", id)
		}
		return condf(v1alpha1.ReasonAPIError, "the enrollment token response has invalid ca_fingerprints")
	}
	exp := metav1.NewTime(tokenExpiry(tok))
	rec.TokenID, rec.TokenExpiresAt, rec.State = id, &exp, rayStateEnrolling
	// The fingerprints go next to the token (ADR-0094 decision 1.2). A
	// control plane without ca_fingerprints adds no key, so the pods get no
	// pin and the StatefulSet stays as it is; once a key exists every token
	// of the group writes its own, empty when it has none. The first key
	// pins the group, so this token already goes to the pinned key, which
	// only the pinned template (applied in this run) reads.
	if len(fps) > 0 || run.pinned() {
		run.setKey(caFingerprintsKey(rec.Pod), []byte(strings.Join(fps, ",")))
	}
	run.setKey(run.tokenKey(rec.Pod), []byte(value))
	run.issued = append(run.issued, rec)
	run.log.Info("enrollment token issued", "token_id", id, "pod", rec.Pod, "expires_at", exp.UTC().Format(time.RFC3339))
	return nil
}

// tokenCAFingerprints returns a token's ca_fingerprints (ADR-0094); ok is
// false when the value does not match the Admin API schema. A token
// without the field (a control plane before ADR-0094) has none.
func tokenCAFingerprints(tok object) (fps []string, ok bool) {
	raw := tok["ca_fingerprints"]
	if raw == nil {
		return nil, true
	}
	list, isList := raw.([]any)
	if !isList || len(list) > maxCAFingerprints {
		return nil, false
	}
	for _, v := range list {
		s, _ := v.(string)
		if len(s) != sha256.Size*2 || strings.Trim(s, "0123456789abcdef") != "" {
			return nil, false
		}
		fps = append(fps, s)
	}
	return fps, true
}

// pinned reports whether the enrollment Secret carries CA fingerprints,
// so the pods read them (pinCAFingerprints). It stays true while the
// Secret exists: a key is emptied, never removed, for a running ordinal.
func (run *rayRun) pinned() bool {
	for k := range run.keys {
		if strings.HasSuffix(k, caFingerprintsKeySuffix) {
			return true
		}
	}
	return false
}

// tokenKey is the key of a pod's token: <pod>, or <pod>.token once the
// group is pinned. Pods of an unpinned template read only <pod>, which
// stays empty while pinned, so a token issued with fingerprints is never
// used without them, even by a pod that restarts before the pinned
// template has rolled out.
func (run *rayRun) tokenKey(pod string) string {
	if run.pinned() {
		return pod + pinnedTokenKeySuffix
	}
	return pod
}

// setKey sets a pod's key; nil removes the token (the key stays, empty,
// because the ray reads ZERORAY_ENROLLMENT_TOKEN_FILE at every start).
func (run *rayRun) setKey(pod string, value []byte) {
	if value == nil {
		value = []byte{}
	}
	if old, ok := run.keys[pod]; ok && string(old) == string(value) {
		return
	}
	run.keys[pod] = value
	run.secretChanged = true
}

// rollbackIssued revokes the tokens of this run after the Secret could not
// be written, so no token exists that only the operator's memory knew.
func (run *rayRun) rollbackIssued(ctx context.Context, records map[int64]*v1alpha1.InClusterRayStatus) {
	for _, rec := range run.issued {
		if c := run.deleteToken(ctx, rec.TokenID); c != nil {
			run.log.Warn("cannot revoke an enrollment token after the Secret write failed; it expires unused", "token_id", rec.TokenID)
		}
		rec.TokenID, rec.TokenExpiresAt, rec.State = "", nil, rayStatePending
		records[rec.Ordinal] = rec
	}
	run.issued = nil
}

// writeSecret writes the enrollment Secret with a key for every ordinal
// that must run.
func (run *rayRun) writeSecret(ctx context.Context, want int64) *condError {
	rg := run.rg
	pinned := run.pinned()
	for i := range want {
		pod := rayPodName(rg, i)
		if _, ok := run.keys[pod]; !ok || pinned {
			// Pinned: the unpinned key stays, empty, for pods of the old
			// template that still read it at start; a token left there is
			// revoked and replaced (its pinned key is empty).
			run.setKey(pod, nil)
		}
		if !pinned {
			continue
		}
		// Pinned pods read their token and fingerprints files at every
		// start, so every ordinal has both keys, empty when unused.
		for _, k := range []string{pod + pinnedTokenKeySuffix, caFingerprintsKey(pod)} {
			if _, ok := run.keys[k]; !ok {
				run.setKey(k, nil)
			}
		}
	}
	if !run.secretChanged || want == 0 {
		return nil
	}
	var sec corev1.Secret
	key := types.NamespacedName{Namespace: rg.Namespace, Name: raySecretName(rg)}
	err := run.r.Client.Get(ctx, key, &sec)
	if apierrors.IsNotFound(err) {
		sec = corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: rg.Namespace, Name: key.Name, Labels: rayLabels(rg)},
			Type: corev1.SecretTypeOpaque, Data: run.keys}
		if err := controllerutil.SetControllerReference(rg, &sec, run.r.Client.Scheme()); err != nil {
			return &condError{Reason: v1alpha1.ReasonAPIError, Message: err.Error(), Retry: true}
		}
		err = run.r.Client.Create(ctx, &sec)
	} else if err == nil {
		sec.Data = run.keys
		err = run.r.Client.Update(ctx, &sec)
	}
	if err != nil {
		// Never the Secret's content: only the Kubernetes error.
		return &condError{Reason: v1alpha1.ReasonAPIError, Message: "write the enrollment Secret " + key.Name + ": " + err.Error(), Retry: true}
	}
	run.secretChanged = false
	return nil
}

// retireOrdinal revokes and deletes the ray and the token of a removed
// ordinal.
func (run *rayRun) retireOrdinal(ctx context.Context, rec *v1alpha1.InClusterRayStatus, why string) *condError {
	if rec.TokenID != "" {
		tok := run.tokens[rec.TokenID]
		state, _ := tok["state"].(string)
		switch state {
		case "active":
			if c := run.deleteToken(ctx, rec.TokenID); c != nil {
				return c
			}
		case "used":
			// Used but not accepted yet: the ray is the ordinal's too.
			if by, _ := tok["used_by"].(string); by != "" && rec.RayID == "" {
				if ray := run.rays[by]; ray != nil {
					rec.RayID = by
				}
			}
		}
	}
	if rec.RayID != "" {
		if c := run.retireRay(ctx, rec.RayID, "in-cluster ray removed by the Kubernetes operator ("+why+")"); c != nil {
			return c
		}
		run.r.Recorder.Eventf(run.rg, nil, "Normal", v1alpha1.EventRayRevoked, "Reconcile",
			"Ray %s of pod %s was revoked and deleted (%s).", rec.RayID, rec.Pod, why)
		run.log.Info("in-cluster ray revoked and deleted", "ray_id", rec.RayID, "pod", rec.Pod, "reason", why)
	}
	return nil
}

// retireRay revokes a ray (unless it is revoked already) and deletes its
// record, each with If-Match from a fresh read; a 412 reads again.
func (run *rayRun) retireRay(ctx context.Context, id, reason string) *condError {
	api := run.r.API
	for range maxWriteAttempts {
		ray, etag, err := api.GetRay(ctx, id)
		if statusOf(err) == http.StatusNotFound {
			return nil
		}
		if err != nil {
			return apiCond(err, "read ray "+id)
		}
		if rayState(ray) != rayStateRevoked {
			ray, etag, err = api.RevokeRay(ctx, id, etag, truncate(reason, 500))
			switch statusOf(err) {
			case http.StatusPreconditionFailed:
				continue
			case http.StatusNotFound:
				return nil
			}
			if err != nil {
				return apiCond(err, "revoke ray "+id)
			}
			if etag == "" {
				etag, _ = ray["etag"].(string)
			}
		}
		err = api.DeleteRay(ctx, id, etag)
		switch statusOf(err) {
		case http.StatusPreconditionFailed:
			continue
		case http.StatusNotFound:
			return nil
		}
		if err != nil {
			return apiCond(err, "delete ray "+id)
		}
		delete(run.rays, id)
		return nil
	}
	return &condError{Reason: v1alpha1.ReasonAPIError, Message: "ray " + id + " kept changing concurrently (412)", Retry: true}
}

// deleteToken revokes an unused token; gone or already used counts as done.
func (run *rayRun) deleteToken(ctx context.Context, id string) *condError {
	err := run.r.API.DeleteEnrollmentToken(ctx, id)
	switch statusOf(err) {
	case http.StatusNotFound, http.StatusConflict:
		return nil
	}
	if err != nil {
		return apiCond(err, "revoke enrollment token "+id)
	}
	return nil
}

// sweep cleans up after tokens that the operator issued for this RayGroup
// object but that no ordinal records (the operator stopped, or a status
// write was lost, between issuing a token and recording it): an unused one
// is revoked once it is orphanTokenAge old, or at once while the RayGroup
// is deleted (no pod may enroll any more). A live ray that enrolled with
// one is revoked and deleted when its ordinal must not run (want == 0
// removes all), so neither scale-down nor deletion leaves a ray behind,
// and when its ordinal runs and has accepted another ray, so a settled
// ordinal never keeps a second, unmanaged identity.
func (run *rayRun) sweep(ctx context.Context, records map[int64]*v1alpha1.InClusterRayStatus, want int64) *condError {
	if run.groupID == "" {
		return nil
	}
	if run.tokens == nil || run.rays == nil {
		toks, err := run.r.API.ListRayTokens(ctx, run.groupID)
		if err != nil {
			return apiCond(err, "list the ray group's enrollment tokens")
		}
		run.tokens = map[string]object{}
		for _, t := range toks {
			if id, _ := t["id"].(string); id != "" {
				run.tokens[id] = t
			}
		}
		rays, err := run.r.API.ListRays(ctx, run.groupID)
		if err != nil {
			return apiCond(err, "list the ray group's rays")
		}
		run.rays = map[string]object{}
		for _, ray := range rays {
			if id, _ := ray["id"].(string); id != "" {
				run.rays[id] = ray
			}
		}
	}
	recorded := map[string]bool{}
	for _, rec := range records {
		recorded[rec.TokenID], recorded[rec.RayID] = true, true
	}
	ids := make([]string, 0, len(run.tokens))
	for id := range run.tokens {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		tok := run.tokens[id]
		ord, ours := tokenOrdinal(run.rg, tok)
		if !ours || recorded[id] {
			continue
		}
		st, _ := tok["state"].(string)
		switch st {
		case "active":
			if run.rg.DeletionTimestamp.IsZero() {
				created, ok := tokenCreated(tok)
				if !ok || run.r.now().Sub(created) < orphanTokenAge {
					continue
				}
			}
			if c := run.deleteToken(ctx, id); c != nil {
				return c
			}
			run.log.Info("unrecorded enrollment token revoked", "token_id", id)
		case "used":
			by, _ := tok["used_by"].(string)
			ray := run.rays[by]
			if by == "" || recorded[by] || ray == nil {
				continue
			}
			pod := rayPodName(run.rg, ord)
			why := "pod " + pod + " is not wanted"
			if ord < want {
				// A running ordinal: only once it has accepted a ray;
				// until then ordinal() checks the unrecorded ray itself.
				rec := records[ord]
				if rec == nil || rec.RayID == "" {
					continue
				}
				why = "pod " + pod + " has accepted ray " + rec.RayID
			}
			if c := run.retireRay(ctx, by, "in-cluster ray removed by the Kubernetes operator ("+why+")"); c != nil {
				return c
			}
			delete(run.rays, by)
			run.r.Recorder.Eventf(run.rg, nil, "Normal", v1alpha1.EventRayRevoked, "Reconcile",
				"Ray %s of pod %s, enrolled with an unrecorded token, was revoked and deleted (%s).", by, pod, why)
			run.log.Info("in-cluster ray of an unrecorded token revoked and deleted", "ray_id", by, "token_id", id, "pod", pod)
		}
	}
	return nil
}

// ---- Kubernetes objects ----

func hashOf(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

// desiredStatefulSet builds the StatefulSet of spec.rays with the pod
// settings of deploy/kubernetes/ray.yaml.
func (r *Reconciler) desiredStatefulSet(rg *v1alpha1.RayGroup, replicas int64) (*appsv1.StatefulSet, *condError) {
	spec := rg.Spec.Rays
	if len(rg.Name) > maxRayGroupNameWithRays {
		return nil, condf(v1alpha1.ReasonInvalidSpec,
			"a RayGroup with spec.rays needs a name of at most %d characters (its pods are <name>-ray-<ordinal>)", maxRayGroupNameWithRays)
	}
	image := spec.Image
	if image == "" {
		image = r.Settings.Rays.Image
	}
	if image == "" {
		return nil, condf(v1alpha1.ReasonInvalidSpec, "spec.rays.image is required: the operator configuration has no default ray image")
	}
	dataPlane := spec.DataPlaneURL
	if dataPlane == "" {
		dataPlane = r.Settings.Rays.DataPlaneURL
	}
	if dataPlane == "" {
		return nil, condf(v1alpha1.ReasonInvalidSpec, "spec.rays.dataPlaneURL is required: the operator configuration has no default data plane URL")
	}
	if err := checkDataPlaneURL(dataPlane); err != nil {
		return nil, condf(v1alpha1.ReasonInvalidSpec, "spec.rays.dataPlaneURL %s", err)
	}
	size := resource.MustParse(defaultRayStorage)
	var storageClass *string
	if st := spec.Storage; st != nil {
		if st.Size != nil {
			size = *st.Size
		}
		if st.StorageClassName != "" {
			storageClass = &st.StorageClassName
		}
	}
	labels := rayLabels(rg)
	env := []corev1.EnvVar{
		{Name: "POD_NAME", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.name"}}},
		{Name: "ZERORAY_ENROLLMENT_DATAPLANE_URL", Value: dataPlane},
		// The key of this pod; the key name is a delivery address only
		// (ADR-0085 decision 3.4).
		{Name: "ZERORAY_ENROLLMENT_TOKEN_FILE", Value: rayEnrollmentDir + "/$(POD_NAME)"},
	}
	mounts := []corev1.VolumeMount{
		{Name: rayStateVolume, MountPath: rayStateDir},
		{Name: "tmp", MountPath: "/tmp"},
		{Name: "enrollment", MountPath: rayEnrollmentDir, ReadOnly: true},
	}
	secretMode := int32(0o440)
	tmpSize := resource.MustParse("64Mi")
	volumes := []corev1.Volume{
		{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: &tmpSize}}},
		{Name: "enrollment", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
			SecretName: raySecretName(rg), DefaultMode: &secretMode}}},
	}
	if ca := spec.DataPlaneCA; ca != nil {
		ref := ca.ConfigMapKeyRef
		env = append(env, corev1.EnvVar{Name: "ZERORAY_RAY_SERVER_CA_FILE", Value: rayDataPlaneCADir + "/ca.crt"})
		mounts = append(mounts, corev1.VolumeMount{Name: "dataplane-ca", MountPath: rayDataPlaneCADir, ReadOnly: true})
		volumes = append(volumes, corev1.Volume{Name: "dataplane-ca", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: ref.Name},
			Items:                []corev1.KeyToPath{{Key: ref.Key, Path: "ca.crt"}},
		}}})
	}
	container := corev1.Container{
		Name:            rayContainerName,
		Image:           image,
		ImagePullPolicy: corev1.PullPolicy(spec.ImagePullPolicy),
		Env:             env,
		VolumeMounts:    mounts,
		SecurityContext: &corev1.SecurityContext{
			AllowPrivilegeEscalation: refTo(false),
			ReadOnlyRootFilesystem:   refTo(true),
			Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		},
	}
	if spec.Resources != nil {
		container.Resources = *spec.Resources.DeepCopy()
	}
	pod := corev1.PodSpec{
		AutomountServiceAccountToken:  refTo(false),
		EnableServiceLinks:            refTo(false),
		TerminationGracePeriodSeconds: refTo(int64(rayTerminationGrace)),
		ImagePullSecrets:              spec.ImagePullSecrets,
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot: refTo(true), RunAsUser: refTo(int64(65532)), RunAsGroup: refTo(int64(65532)), FSGroup: refTo(int64(65532)),
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		Containers: []corev1.Container{container},
		Volumes:    volumes,
	}
	if sc := spec.Scheduling; sc != nil {
		pod.NodeSelector = sc.NodeSelector
		pod.Tolerations = sc.Tolerations
		pod.Affinity = sc.Affinity
		pod.PriorityClassName = sc.PriorityClassName
	}
	if pod.Affinity == nil {
		pod.Affinity = &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{
			PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{{Weight: 100, PodAffinityTerm: corev1.PodAffinityTerm{
				TopologyKey: "kubernetes.io/hostname", LabelSelector: &metav1.LabelSelector{MatchLabels: raySelector(rg)},
			}}},
		}}
	}
	claim := corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: rayStateVolume, Labels: labels},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			StorageClassName: storageClass,
			Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: size}},
		},
	}
	n := int32(replicas) //nolint:gosec // bounded by the CRD (maximum 64)
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: rg.Namespace, Name: rayStatefulSetName(rg), Labels: labels},
		Spec: appsv1.StatefulSetSpec{
			Replicas: &n,
			// The headless Service that governs the set (applyService).
			ServiceName: rayStatefulSetName(rg),
			Selector:    &metav1.LabelSelector{MatchLabels: raySelector(rg)},
			// Every ray starts at once: a ray waiting for its token must not
			// hold back the others.
			PodManagementPolicy: appsv1.ParallelPodManagement,
			UpdateStrategy:      appsv1.StatefulSetUpdateStrategy{Type: appsv1.RollingUpdateStatefulSetStrategyType},
			// Scale-down and deletion delete the identity volumes; their
			// rays are revoked by the operator.
			PersistentVolumeClaimRetentionPolicy: &appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy{
				WhenDeleted: appsv1.DeletePersistentVolumeClaimRetentionPolicyType,
				WhenScaled:  appsv1.DeletePersistentVolumeClaimRetentionPolicyType,
			},
			Template:             corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: pod},
			VolumeClaimTemplates: []corev1.PersistentVolumeClaim{claim},
		},
	}
	sts.Annotations = map[string]string{
		annotationSpecHash:  hashOf(sts.Spec.Template),
		annotationClaimHash: hashOf(sts.Spec.VolumeClaimTemplates),
	}
	return sts, nil
}

// templatePinned reports whether a pod template reads the CA fingerprints
// file (pinCAFingerprints).
func templatePinned(t *corev1.PodTemplateSpec) bool {
	for _, c := range t.Spec.Containers {
		for _, e := range c.Env {
			if c.Name == rayContainerName && e.Name == caFingerprintsFileEnv {
				return true
			}
		}
	}
	return false
}

// pinCAFingerprints lets each pod read the CA fingerprints of its token
// from the enrollment Secret (ZERORAY_ENROLLMENT_CA_FINGERPRINTS in its
// _FILE form, ADR-0094 decision 1.2) and its token from the pinned key
// <pod>.token. It is applied only once the Secret carries fingerprints, so
// a StatefulSet of an operator upgrade or of a control plane without
// ca_fingerprints keeps its template and its pods. The ray reads the
// fingerprints only at enrollment; an empty file means no pin.
func pinCAFingerprints(sts *appsv1.StatefulSet) {
	c := &sts.Spec.Template.Spec.Containers[0]
	for i := range c.Env {
		if c.Env[i].Name == "ZERORAY_ENROLLMENT_TOKEN_FILE" {
			c.Env[i].Value = rayEnrollmentDir + "/$(POD_NAME)" + pinnedTokenKeySuffix
		}
	}
	c.Env = append(c.Env, corev1.EnvVar{Name: caFingerprintsFileEnv,
		Value: rayEnrollmentDir + "/$(POD_NAME)" + caFingerprintsKeySuffix})
	sts.Annotations[annotationSpecHash] = hashOf(sts.Spec.Template)
}

// checkStorage refuses a changed spec.rays.storage while the StatefulSet
// exists, because a StatefulSet's volumeClaimTemplates cannot change.
func (run *rayRun) checkStorage(ctx context.Context, desired *appsv1.StatefulSet) *condError {
	var cur appsv1.StatefulSet
	err := run.r.Client.Get(ctx, client.ObjectKeyFromObject(desired), &cur)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return &condError{Reason: v1alpha1.ReasonAPIError, Message: "read the StatefulSet: " + err.Error(), Retry: true}
	}
	if !ownedBy(&cur, run.rg) {
		return condf(v1alpha1.ReasonOwnershipConflict, "StatefulSet %s exists and is not owned by this RayGroup", cur.Name)
	}
	if cur.Annotations[annotationClaimHash] != desired.Annotations[annotationClaimHash] {
		return condf(v1alpha1.ReasonInvalidSpec,
			"spec.rays.storage cannot change while the rays run (a StatefulSet's volumes are fixed); set spec.rays.replicas to 0 first, which revokes the rays")
	}
	return nil
}

func (run *rayRun) applyStatefulSet(ctx context.Context, desired *appsv1.StatefulSet) *condError {
	c := run.r.Client
	var cur appsv1.StatefulSet
	err := c.Get(ctx, client.ObjectKeyFromObject(desired), &cur)
	if apierrors.IsNotFound(err) {
		if err := controllerutil.SetControllerReference(run.rg, desired, c.Scheme()); err != nil {
			return &condError{Reason: v1alpha1.ReasonAPIError, Message: err.Error(), Retry: true}
		}
		if err := c.Create(ctx, desired); err != nil {
			return &condError{Reason: v1alpha1.ReasonAPIError, Message: "create the StatefulSet: " + err.Error(), Retry: true}
		}
		run.log.Info("ray StatefulSet created", "statefulset", desired.Name, "replicas", *desired.Spec.Replicas)
		return nil
	}
	if err != nil {
		return &condError{Reason: v1alpha1.ReasonAPIError, Message: "read the StatefulSet: " + err.Error(), Retry: true}
	}
	if !cur.DeletionTimestamp.IsZero() {
		// Scaled to 0 and back before the old StatefulSet's pods stopped.
		return &condError{Reason: v1alpha1.ReasonDependencyNotReady, RetryAfter: run.r.Settings.Rays.PollInterval,
			Message: "the previous StatefulSet " + cur.Name + " is still being deleted; it is created again once its pods have stopped"}
	}
	if cur.Annotations[annotationSpecHash] == desired.Annotations[annotationSpecHash] &&
		cur.Spec.Replicas != nil && *cur.Spec.Replicas == *desired.Spec.Replicas {
		return nil
	}
	cur.Spec.Replicas = desired.Spec.Replicas
	cur.Spec.Template = desired.Spec.Template
	cur.Spec.PersistentVolumeClaimRetentionPolicy = desired.Spec.PersistentVolumeClaimRetentionPolicy
	if cur.Annotations == nil {
		cur.Annotations = map[string]string{}
	}
	cur.Annotations[annotationSpecHash] = desired.Annotations[annotationSpecHash]
	cur.Labels = desired.Labels
	if err := c.Update(ctx, &cur); err != nil {
		return &condError{Reason: v1alpha1.ReasonAPIError, Message: "update the StatefulSet: " + err.Error(), Retry: true}
	}
	run.log.Info("ray StatefulSet updated", "statefulset", cur.Name, "replicas", *cur.Spec.Replicas)
	return nil
}

// desiredNetworkPolicy limits the rays' egress to DNS, the data plane's
// tunnel endpoint and the RayGroup's own namespace (where the applications
// that publish through the group are, ADR-0085 decision 3.4) and refuses
// all ingress: a ray publishes no port.
func (r *Reconciler) desiredNetworkPolicy(rg *v1alpha1.RayGroup) (*networkingv1.NetworkPolicy, error) {
	np := r.Settings.Rays.NetworkPolicy
	dnsPeers, err := np.DNS.Peers()
	if err != nil {
		return nil, err
	}
	dpPeers, err := np.DataPlane.Peers()
	if err != nil {
		return nil, err
	}
	udp, tcp := corev1.ProtocolUDP, corev1.ProtocolTCP
	var dnsPorts, dpPorts []networkingv1.NetworkPolicyPort
	for _, p := range np.DNS.Ports {
		port := intstr.FromInt32(int32(p)) //nolint:gosec // validated 1..65535
		dnsPorts = append(dnsPorts, networkingv1.NetworkPolicyPort{Protocol: &udp, Port: &port},
			networkingv1.NetworkPolicyPort{Protocol: &tcp, Port: &port})
	}
	for _, p := range np.DataPlane.Ports {
		port := intstr.FromInt32(int32(p)) //nolint:gosec // validated 1..65535
		dpPorts = append(dpPorts, networkingv1.NetworkPolicyPort{Protocol: &tcp, Port: &port})
	}
	own := networkingv1.NetworkPolicyPeer{NamespaceSelector: &metav1.LabelSelector{
		MatchLabels: map[string]string{"kubernetes.io/metadata.name": rg.Namespace}}}
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: rg.Namespace, Name: rayStatefulSetName(rg), Labels: rayLabels(rg)},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: raySelector(rg)},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{
				{To: dnsPeers, Ports: dnsPorts},
				{To: dpPeers, Ports: dpPorts},
				{To: []networkingv1.NetworkPolicyPeer{own}},
			},
		},
	}, nil
}

func (run *rayRun) applyNetworkPolicy(ctx context.Context) *condError {
	c := run.r.Client
	key := types.NamespacedName{Namespace: run.rg.Namespace, Name: rayStatefulSetName(run.rg)}
	var cur networkingv1.NetworkPolicy
	err := c.Get(ctx, key, &cur)
	if err != nil && !apierrors.IsNotFound(err) {
		return &condError{Reason: v1alpha1.ReasonAPIError, Message: "read the NetworkPolicy: " + err.Error(), Retry: true}
	}
	exists := err == nil
	if exists && !ownedBy(&cur, run.rg) {
		return condf(v1alpha1.ReasonOwnershipConflict, "NetworkPolicy %s exists and is not owned by this RayGroup", cur.Name)
	}
	if !run.r.Settings.Rays.NetworkPolicy.Enabled {
		if exists {
			if err := c.Delete(ctx, &cur); err != nil && !apierrors.IsNotFound(err) {
				return &condError{Reason: v1alpha1.ReasonAPIError, Message: "delete the NetworkPolicy: " + err.Error(), Retry: true}
			}
		}
		return nil
	}
	desired, err := run.r.desiredNetworkPolicy(run.rg)
	if err != nil {
		return condf(v1alpha1.ReasonInvalidSpec, "operator.rays.network_policy: %v", err)
	}
	hash := hashOf(desired.Spec)
	if !exists {
		desired.Annotations = map[string]string{annotationSpecHash: hash}
		if err := controllerutil.SetControllerReference(run.rg, desired, c.Scheme()); err != nil {
			return &condError{Reason: v1alpha1.ReasonAPIError, Message: err.Error(), Retry: true}
		}
		if err := c.Create(ctx, desired); err != nil {
			return &condError{Reason: v1alpha1.ReasonAPIError, Message: "create the NetworkPolicy: " + err.Error(), Retry: true}
		}
		return nil
	}
	if cur.Annotations[annotationSpecHash] == hash {
		return nil
	}
	cur.Spec = desired.Spec
	cur.Labels = desired.Labels
	if cur.Annotations == nil {
		cur.Annotations = map[string]string{}
	}
	cur.Annotations[annotationSpecHash] = hash
	if err := c.Update(ctx, &cur); err != nil {
		return &condError{Reason: v1alpha1.ReasonAPIError, Message: "update the NetworkPolicy: " + err.Error(), Retry: true}
	}
	return nil
}

// checkOwned refuses to issue tokens while the NetworkPolicy or the
// headless Service <name>-ray exists and belongs to something else, like
// checkStorage does for the StatefulSet: no ray may start without them.
func (run *rayRun) checkOwned(ctx context.Context) *condError {
	key := types.NamespacedName{Namespace: run.rg.Namespace, Name: rayStatefulSetName(run.rg)}
	for _, o := range []client.Object{&networkingv1.NetworkPolicy{}, &corev1.Service{}} {
		err := run.r.Client.Get(ctx, key, o)
		if apierrors.IsNotFound(err) {
			continue
		}
		kind := strings.TrimPrefix(fmt.Sprintf("%T", o), "*v1.")
		if err != nil {
			return &condError{Reason: v1alpha1.ReasonAPIError, Message: "read the " + kind + ": " + err.Error(), Retry: true}
		}
		if !ownedBy(o, run.rg) {
			return condf(v1alpha1.ReasonOwnershipConflict, "%s %s exists and is not owned by this RayGroup", kind, key.Name)
		}
	}
	return nil
}

// desiredService is the headless Service that governs the StatefulSet
// (spec.serviceName). It publishes no port: a ray accepts no connection,
// and the NetworkPolicy refuses all ingress.
func desiredService(rg *v1alpha1.RayGroup) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: rg.Namespace, Name: rayStatefulSetName(rg), Labels: rayLabels(rg)},
		Spec: corev1.ServiceSpec{
			ClusterIP: corev1.ClusterIPNone,
			Selector:  raySelector(rg),
		},
	}
}

func (run *rayRun) applyService(ctx context.Context) *condError {
	c := run.r.Client
	desired := desiredService(run.rg)
	var cur corev1.Service
	err := c.Get(ctx, client.ObjectKeyFromObject(desired), &cur)
	if apierrors.IsNotFound(err) {
		if err := controllerutil.SetControllerReference(run.rg, desired, c.Scheme()); err != nil {
			return &condError{Reason: v1alpha1.ReasonAPIError, Message: err.Error(), Retry: true}
		}
		if err := c.Create(ctx, desired); err != nil {
			return &condError{Reason: v1alpha1.ReasonAPIError, Message: "create the Service: " + err.Error(), Retry: true}
		}
		return nil
	}
	if err != nil {
		return &condError{Reason: v1alpha1.ReasonAPIError, Message: "read the Service: " + err.Error(), Retry: true}
	}
	if !ownedBy(&cur, run.rg) {
		return condf(v1alpha1.ReasonOwnershipConflict, "Service %s exists and is not owned by this RayGroup", cur.Name)
	}
	if cur.Spec.ClusterIP != corev1.ClusterIPNone {
		// clusterIP cannot change: a Service that is not headless is
		// replaced (it is recreated on the next reconcile).
		if err := c.Delete(ctx, &cur); err != nil && !apierrors.IsNotFound(err) {
			return &condError{Reason: v1alpha1.ReasonAPIError, Message: "delete the Service: " + err.Error(), Retry: true}
		}
		return &condError{Reason: v1alpha1.ReasonAPIError, Message: "the Service " + cur.Name + " was not headless and is replaced", Retry: true}
	}
	if hashOf(cur.Spec.Selector) == hashOf(desired.Spec.Selector) && len(cur.Spec.Ports) == 0 {
		return nil
	}
	cur.Spec.Selector, cur.Spec.Ports = desired.Spec.Selector, nil
	cur.Labels = desired.Labels
	if err := c.Update(ctx, &cur); err != nil {
		return &condError{Reason: v1alpha1.ReasonAPIError, Message: "update the Service: " + err.Error(), Retry: true}
	}
	return nil
}

// deleteObjects removes the in-cluster ray objects that this RayGroup owns
// (no rays wanted). The StatefulSet goes first, with foreground
// propagation, so it stays until its pods have stopped; the NetworkPolicy
// and the Service are deleted only once it is gone, so no ray pod runs
// without its egress limits. existed reports whether an object was there,
// waiting that the StatefulSet still exists (the caller polls again).
// While the RayGroup itself is deleted, whatever is left then goes with it
// through the owner references.
func (run *rayRun) deleteObjects(ctx context.Context) (existed, waiting bool, _ *condError) {
	key := types.NamespacedName{Namespace: run.rg.Namespace, Name: rayStatefulSetName(run.rg)}
	var sts appsv1.StatefulSet
	err := run.r.Client.Get(ctx, key, &sts)
	switch {
	case err != nil && !apierrors.IsNotFound(err):
		return false, false, &condError{Reason: v1alpha1.ReasonAPIError, Message: "read the StatefulSet: " + err.Error(), Retry: true}
	case err == nil && ownedBy(&sts, run.rg):
		if sts.DeletionTimestamp.IsZero() {
			err := run.r.Client.Delete(ctx, &sts, client.PropagationPolicy(metav1.DeletePropagationForeground))
			if err != nil && !apierrors.IsNotFound(err) {
				return true, true, &condError{Reason: v1alpha1.ReasonAPIError, Message: "delete the StatefulSet: " + err.Error(), Retry: true}
			}
			run.log.Info("ray StatefulSet deleted", "statefulset", key.Name)
		}
		return true, true, nil
	}
	for _, o := range []client.Object{&networkingv1.NetworkPolicy{}, &corev1.Service{}} {
		err := run.r.Client.Get(ctx, key, o)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return existed, false, &condError{Reason: v1alpha1.ReasonAPIError, Message: "read " + key.Name + ": " + err.Error(), Retry: true}
		}
		if !ownedBy(o, run.rg) {
			continue
		}
		existed = true
		if err := run.r.Client.Delete(ctx, o); err != nil && !apierrors.IsNotFound(err) {
			return existed, false, &condError{Reason: v1alpha1.ReasonAPIError, Message: "delete " + key.Name + ": " + err.Error(), Retry: true}
		}
		run.log.Info("in-cluster ray object deleted", "object", fmt.Sprintf("%T", o), "name", key.Name)
	}
	return existed, false, nil
}

// deleteSecret deletes the enrollment Secret that this RayGroup owns.
func (run *rayRun) deleteSecret(ctx context.Context) (bool, *condError) {
	var sec corev1.Secret
	err := run.r.Client.Get(ctx, types.NamespacedName{Namespace: run.rg.Namespace, Name: raySecretName(run.rg)}, &sec)
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, &condError{Reason: v1alpha1.ReasonAPIError, Message: "read the enrollment Secret: " + err.Error(), Retry: true}
	}
	if !ownedBy(&sec, run.rg) {
		return false, nil
	}
	if err := run.r.Client.Delete(ctx, &sec); err != nil && !apierrors.IsNotFound(err) {
		return true, &condError{Reason: v1alpha1.ReasonAPIError, Message: "delete the enrollment Secret: " + err.Error(), Retry: true}
	}
	return true, nil
}

// raysReady decides Ready for a RayGroup with spec.rays: at least one of
// its rays is online (ADR-0085 decision 6).
func raysReady(rg *v1alpha1.RayGroup) (bool, string) {
	want := wantedRays(rg)
	online := 0
	for _, rec := range rg.Status.Rays {
		if rec.Ordinal < want && rec.State == rayStateOnline {
			online++
		}
	}
	msg := fmt.Sprintf("%d of %d in-cluster rays are online.", online, want)
	if online == 0 {
		return false, msg + " See status.rays."
	}
	return true, msg
}

func refTo[T any](v T) *T { return &v }
