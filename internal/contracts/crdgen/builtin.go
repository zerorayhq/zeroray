package crdgen

import (
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Shapes of the operator members and of the status (ADR-0085 decisions 3, 4
// and 6). They are built in here, not taken from admin.yaml, because they
// describe Kubernetes objects, not Admin API members.

const kubernetesNameMax = 253

func kubeName(desc string) *Schema {
	return &Schema{Description: desc, Type: "string", MinLength: intNode(1), MaxLength: intNode(kubernetesNameMax), GoValue: true}
}

// resourceID returns the ResourceId schema of admin.yaml with another description.
func resourceID(doc *Document, desc string) (*Schema, error) {
	n, err := doc.resolve(resourceIDRef)
	if err != nil {
		return nil, err
	}
	c := &converter{doc: doc, allowIDRefs: true}
	s, err := c.convert(n, "")
	if err != nil {
		return nil, err
	}
	s.Description = desc
	s.IDRef = false
	s.GoValue = true
	return s, nil
}

// operatorMember returns the schema of a built-in operator member type.
func operatorMember(doc *Document, typ string) (*Schema, error) {
	switch typ {
	case "RayGroupReference":
		id, err := resourceID(doc, "ID of an external ray group, one that no custom resource manages. The operator "+
			"configuration must list it for this namespace (allowedNamespaces), otherwise the reason is "+
			"RayGroupNotAllowed.")
		if err != nil {
			return nil, err
		}
		return &Schema{
			Description: "The ray group the application is published through (Admin API member `ray_group_id`): " +
				"`name` of a RayGroup in the same namespace, or `id` of an external ray group (ADR-0085 decision 3.1). " +
				"Exactly one of the two.",
			Type: "object",
			Properties: []*Property{
				{Name: "name", Schema: kubeName("Name of a RayGroup in the same namespace.")},
				{Name: "id", Schema: id},
			},
			OneOf:  [][]string{{"name"}, {"id"}},
			GoName: "RayGroupReference",
		}, nil
	case "PolicyReference":
		kind := &Schema{
			Description: "Kind of the referenced policy. An AccessPolicy must be in the same namespace; a " +
				"ClusterAccessPolicy must admit this namespace in its allowedNamespaces, otherwise the reason is " +
				"PolicyNotAllowed.",
			Type:    "string",
			Enum:    []*yaml.Node{str("AccessPolicy"), str("ClusterAccessPolicy")},
			Default: str("AccessPolicy"),
			GoValue: true,
		}
		return &Schema{
			Description: "The policy assigned to the application (`PUT /applications/{id}/policy`, ADR-0085 decision " +
				"3.1). Absent: the application stays unassigned and therefore denied (section 7.4 rule 5).",
			Type: "object",
			Properties: []*Property{
				{Name: "kind", Schema: kind},
				{Name: "name", Schema: kubeName("Name of the AccessPolicy or ClusterAccessPolicy.")},
			},
			Required: []string{"name"},
			GoName:   "PolicyReference",
		}, nil
	case "InClusterRays":
		return inClusterRays(), nil
	case "InClusterRayStatuses":
		return inClusterRayStatuses(doc)
	case "NamespaceSelector":
		return namespaceSelector("The namespaces whose Applications may use this policy (the policy author's " +
			"consent, ADR-0085 decision 3.2). Absent admits no namespace; an empty selector admits every namespace."), nil
	default:
		return nil, fmt.Errorf("unknown operator member type %q", typ)
	}
}

func namespaceSelector(desc string) *Schema {
	expr := &Schema{
		Type: "object",
		Properties: []*Property{
			{Name: "key", Schema: &Schema{Description: "The label key that the selector applies to.", Type: "string"}},
			{Name: "operator", Schema: &Schema{Description: "One of In, NotIn, Exists and DoesNotExist.", Type: "string"}},
			{Name: "values", Schema: &Schema{
				Description: "Values for In and NotIn; empty for Exists and DoesNotExist.",
				Type:        "array", Items: &Schema{Type: "string"}, ListType: "atomic",
			}},
		},
		Required: []string{"key", "operator"},
	}
	return &Schema{
		Description: desc,
		Type:        "object",
		Properties: []*Property{
			{Name: "matchExpressions", Schema: &Schema{
				Description: "Label selector requirements, combined with AND.",
				Type:        "array", Items: expr, ListType: "atomic",
			}},
			{Name: "matchLabels", Schema: &Schema{
				Description:          "Labels that must match exactly, combined with AND.",
				Type:                 "object",
				AdditionalProperties: &Schema{Type: "string"},
			}},
		},
		MapType:    "atomic",
		GoExternal: "metav1.LabelSelector",
	}
}

func keySelector(what string) *Schema {
	return &Schema{
		Description: "A key of a " + what + " in the namespace of the custom resource.",
		Type:        "object",
		Properties: []*Property{
			{Name: "name", Schema: kubeName("Name of the " + what + ".")},
			{Name: "key", Schema: &Schema{
				Description: "The key whose value is used.",
				Type:        "string", MinLength: intNode(1), MaxLength: intNode(kubernetesNameMax),
				Pattern: `^[-._a-zA-Z0-9]+$`,
			}},
		},
		Required: []string{"name", "key"},
		GoName:   "KeySelector",
	}
}

// valuesFrom returns spec.valuesFrom for the allowed paths; secret paths are
// write-only members, which only a Secret may supply.
func valuesFrom(paths, secret []string) *Schema {
	source := &Schema{
		Description: "Where the value comes from: exactly one of secretKeyRef and configMapKeyRef.",
		Type:        "object",
		Properties: []*Property{
			{Name: "secretKeyRef", Schema: keySelector("Secret")},
			{Name: "configMapKeyRef", Schema: keySelector("ConfigMap")},
		},
		OneOf:  [][]string{{"secretKeyRef"}, {"configMapKeyRef"}},
		GoName: "ValueSource",
	}
	desc := "Values of members of the create body read from Secrets or ConfigMaps, by the member's path in the " +
		"create body (ADR-0085 decision 4). Allowed paths: " + backquoted(paths) + "."
	rules := []Validation{{
		Rule:    "self.all(k, k in " + celList(paths) + ")",
		Message: "valuesFrom keys must be one of " + strings.Join(paths, ", "),
	}}
	if len(secret) > 0 {
		desc += " Write-only members (" + backquoted(secret) + ") come only from a Secret; their values are never " +
			"stored in the custom resource, logged or returned."
		rules = append(rules, Validation{
			Rule:    "self.all(k, !(k in " + celList(secret) + ") || has(self[k].secretKeyRef))",
			Message: "write-only members come only from a Secret (secretKeyRef): " + strings.Join(secret, ", "),
		})
	}
	return &Schema{
		Description:          desc,
		Type:                 "object",
		AdditionalProperties: source,
		MaxProperties:        len(paths),
		Validations:          rules,
	}
}

// exclusiveValueRule forbids setting a member both in the spec and in valuesFrom.
func exclusiveValueRule(path string) Validation {
	conds := []string{"has(self.valuesFrom)", "'" + path + "' in self.valuesFrom"}
	parts := strings.Split(path, ".")
	for i := range parts {
		conds = append(conds, "has(self."+strings.Join(parts[:i+1], ".")+")")
	}
	return Validation{
		Rule:    "!(" + strings.Join(conds, " && ") + ")",
		Message: path + " is set both in the spec and in valuesFrom",
	}
}

// statusBase returns the Kubernetes part of the status (ADR-0085 decision 6).
func statusBase(doc *Document, withValuesFrom bool) (*Schema, error) {
	id, err := resourceID(doc, "ID of the Admin API resource, set after the create. Policy documents reference a "+
		"sub-policy by this ID (ADR-0085 owner decision 5).")
	if err != nil {
		return nil, err
	}
	props := []*Property{
		{Name: "id", Schema: id},
		{Name: "etag", Schema: &Schema{Description: "Entity tag of the resource at the last read or write.", Type: "string", GoValue: true}},
		{Name: "observedGeneration", Schema: &Schema{
			Description: "The generation of the custom resource that the last reconcile handled.",
			Type:        "integer", Format: "int64", Minimum: intNode(0), GoValue: true,
		}},
		{Name: "lastSyncTime", Schema: &Schema{
			Description: "When the operator last wrote the spec to ZeroRay or found it in sync.",
			Type:        "string", Format: "date-time", GoExternal: "metav1.Time",
		}},
		{Name: "conditions", Schema: conditions()},
	}
	if withValuesFrom {
		props = append(props, &Property{Name: "valuesFromVersions", Schema: &Schema{
			Description: "Per valuesFrom path, the uid and resourceVersion of the Secret or ConfigMap whose value was " +
				"last sent. A value is sent again when they change (ADR-0085 decision 6). No value or hash is stored.",
			Type: "object",
			AdditionalProperties: &Schema{
				Type: "object",
				Properties: []*Property{
					{Name: "uid", Schema: &Schema{Description: "uid of the Secret or ConfigMap.", Type: "string", GoValue: true}},
					{Name: "resourceVersion", Schema: &Schema{Description: "resourceVersion of the Secret or ConfigMap.", Type: "string", GoValue: true}},
				},
				GoName: "ValuesFromVersion",
			},
		}})
	}
	return &Schema{
		Description: "Observed state, written by the operator (ADR-0085 decision 6).",
		Type:        "object",
		Properties:  props,
	}, nil
}

// conditions is the schema of []metav1.Condition.
func conditions() *Schema {
	item := &Schema{
		Type: "object",
		Properties: []*Property{
			{Name: "lastTransitionTime", Schema: &Schema{
				Description: "When the condition last changed its status.", Type: "string", Format: "date-time",
			}},
			{Name: "message", Schema: &Schema{
				Description: "Human-readable details; never a secret.", Type: "string", MaxLength: intNode(32768),
			}},
			{Name: "observedGeneration", Schema: &Schema{
				Description: "The generation the condition was set for.", Type: "integer", Format: "int64", Minimum: intNode(0),
			}},
			{Name: "reason", Schema: &Schema{
				Description: "CamelCase reason for the last transition.",
				Type:        "string", MinLength: intNode(1), MaxLength: intNode(1024),
				Pattern: `^[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?$`,
			}},
			{Name: "status", Schema: &Schema{
				Description: "True, False or Unknown.",
				Type:        "string", Enum: []*yaml.Node{str("True"), str("False"), str("Unknown")},
			}},
			{Name: "type", Schema: &Schema{
				Description: "Condition type: Synced or Ready.",
				Type:        "string", MaxLength: intNode(316),
				Pattern: `^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])$`,
			}},
		},
		Required:   []string{"lastTransitionTime", "message", "reason", "status", "type"},
		GoExternal: "metav1.Condition",
	}
	return &Schema{
		Description: "Conditions Synced and Ready, each with its observedGeneration (ADR-0085 decision 6).",
		Type:        "array",
		Items:       item,
		ListType:    "map",
		ListMapKeys: []string{"type"},
	}
}

func celList(items []string) string {
	q := make([]string, len(items))
	for i, it := range items {
		q[i] = "'" + it + "'"
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func backquoted(items []string) string {
	q := make([]string, len(items))
	for i, it := range items {
		q[i] = "`" + it + "`"
	}
	return strings.Join(q, ", ")
}

// quantityPattern is the pattern of a Kubernetes resource quantity.
const quantityPattern = `^(\+|-)?(([0-9]+(\.[0-9]*)?)|(\.[0-9]+))(([KMGTPE]i)|[numkMGTPE]|([eE](\+|-)?(([0-9]+(\.[0-9]*)?)|(\.[0-9]+))))?$`

func quantity(desc string) *Schema {
	return &Schema{Description: desc, IntOrString: true, Pattern: quantityPattern, GoExternal: "resource.Quantity"}
}

func goString(desc string, maxLength int) *Schema {
	return &Schema{Description: desc, Type: "string", MaxLength: intNode(maxLength), GoValue: true}
}

// inClusterRays is spec.rays of RayGroup: the rays the operator runs in the
// RayGroup's namespace and enrolls itself (ADR-0085 decision 3.4). Its
// members are Kubernetes settings, so they are camelCase.
func inClusterRays() *Schema {
	quantities := &Schema{Type: "object", AdditionalProperties: quantity("")}
	resources := &Schema{
		Description: "Compute resources of the ray container (requests and limits by resource name).",
		Type:        "object",
		Properties: []*Property{
			{Name: "limits", Schema: quantities},
			{Name: "requests", Schema: quantities},
		},
		GoExternal: "corev1.ResourceRequirements",
	}
	toleration := &Schema{
		Type: "object",
		Properties: []*Property{
			{Name: "key", Schema: &Schema{Type: "string"}},
			{Name: "operator", Schema: &Schema{Type: "string", Enum: []*yaml.Node{str("Exists"), str("Equal")}}},
			{Name: "value", Schema: &Schema{Type: "string"}},
			{Name: "effect", Schema: &Schema{Type: "string", Enum: []*yaml.Node{str("NoSchedule"), str("PreferNoSchedule"), str("NoExecute")}}},
			{Name: "tolerationSeconds", Schema: &Schema{Type: "integer", Format: "int64"}},
		},
		GoExternal: "corev1.Toleration",
	}
	scheduling := &Schema{
		Description: "Where the ray pods run.",
		Type:        "object",
		Properties: []*Property{
			{Name: "nodeSelector", Schema: &Schema{
				Description: "Node labels that must match.", Type: "object", AdditionalProperties: &Schema{Type: "string"},
			}},
			{Name: "tolerations", Schema: &Schema{
				Description: "Tolerations of the ray pods.", Type: "array", Items: toleration, ListType: "atomic",
			}},
			{Name: "affinity", Schema: &Schema{
				Description: "Affinity of the ray pods (a Kubernetes Affinity). Absent prefers spreading the rays over nodes.",
				Type:        "object", PreserveUnknown: true, GoExternal: "corev1.Affinity",
			}},
			{Name: "priorityClassName", Schema: goString("PriorityClass of the ray pods.", 253)},
		},
		GoName: "InClusterRayScheduling",
	}
	storage := &Schema{
		Description: "The identity volume of each ray (one PersistentVolumeClaim per pod, deleted on scale-down and " +
			"with the RayGroup). It holds the ray's key, certificate and configuration. The StatefulSet cannot change " +
			"it: to change it, set replicas to 0 (which revokes the rays) and then the new storage.",
		Type: "object",
		Properties: []*Property{
			{Name: "size", Schema: quantity("Requested size. Absent: 64Mi.")},
			{Name: "storageClassName", Schema: goString("StorageClass of the volumes. Absent: the cluster's default.", 253)},
		},
		GoName: "InClusterRayStorage",
	}
	ca := &Schema{
		Description: "PEM bundle that verifies the data plane's tunnel certificate in addition to the system roots, " +
			"for data planes with a private CA. Mounted into the ray pods (ZERORAY_RAY_SERVER_CA_FILE).",
		Type:       "object",
		Properties: []*Property{{Name: "configMapKeyRef", Schema: keySelector("ConfigMap")}},
		Required:   []string{"configMapKeyRef"},
		GoName:     "InClusterRayDataPlaneCA",
	}
	pullSecret := &Schema{
		Type:       "object",
		Properties: []*Property{{Name: "name", Schema: kubeName("Name of a Secret of type kubernetes.io/dockerconfigjson in the namespace.")}},
		Required:   []string{"name"},
		GoExternal: "corev1.LocalObjectReference",
	}
	return &Schema{
		Description: "Rays that the operator runs in this namespace and enrolls automatically (ADR-0085 decision " +
			"3.4): a StatefulSet with one identity volume per ray, one single-use enrollment token per ray without " +
			"identity in the Secret <name>-ray-enrollment, and a NetworkPolicy that limits the rays' egress. Absent " +
			"or replicas 0: no in-cluster rays; the operator revokes and deletes the rays it enrolled.",
		Type: "object",
		Properties: []*Property{
			{Name: "replicas", Schema: &Schema{
				Description: "Number of rays. Scaling down revokes and deletes the rays of the removed ordinals.",
				Type:        "integer", Minimum: intNode(0), Maximum: intNode(64),
			}},
			{Name: "image", Schema: goString("Ray image. Absent: the ray image of the operator's version (operator configuration).", 1024)},
			{Name: "imagePullPolicy", Schema: &Schema{
				Description: "Pull policy of the ray image. Absent: the Kubernetes default.",
				Type:        "string", Enum: []*yaml.Node{str("Always"), str("IfNotPresent"), str("Never")}, GoValue: true,
			}},
			{Name: "imagePullSecrets", Schema: &Schema{
				Description: "Secrets for pulling the ray image.", Type: "array", Items: pullSecret, ListType: "atomic",
			}},
			{Name: "dataPlaneURL", Schema: &Schema{
				Description: "Tunnel host of the data plane, https://<tunnel host>[:port] " +
					"(ZERORAY_ENROLLMENT_DATAPLANE_URL). Absent: the operator configuration's default.",
				Type: "string", MaxLength: intNode(2048), Pattern: `^https://[^/?#@\s]+/?$`, GoValue: true,
			}},
			{Name: "dataPlaneCA", Schema: ca},
			{Name: "resources", Schema: resources},
			{Name: "storage", Schema: storage},
			{Name: "scheduling", Schema: scheduling},
		},
		Required: []string{"replicas"},
		GoName:   "InClusterRays",
	}
}

// inClusterRayStatuses is status.rays of RayGroup: per ordinal the ray the
// operator enrolled, or the enrollment token it issued (never the token
// itself, ADR-0085 decision 3.4).
func inClusterRayStatuses(doc *Document) (*Schema, error) {
	rayID, err := resourceID(doc, "ID of the ray enrolled for this ordinal.")
	if err != nil {
		return nil, err
	}
	tokenID, err := resourceID(doc, "ID of the outstanding enrollment token of this ordinal (never the token).")
	if err != nil {
		return nil, err
	}
	item := &Schema{
		Type: "object",
		Properties: []*Property{
			{Name: "ordinal", Schema: &Schema{Description: "Ordinal of the StatefulSet pod.", Type: "integer", Minimum: intNode(0)}},
			{Name: "pod", Schema: goString("Name of the pod.", 253)},
			{Name: "rayID", Schema: rayID},
			{Name: "state", Schema: goString("The ray's state in ZeroRay (online, offline, draining, revoked), "+
				"or enrolling while its enrollment token is outstanding.", 32)},
			{Name: "tokenID", Schema: tokenID},
			{Name: "tokenExpiresAt", Schema: &Schema{
				Description: "When the outstanding enrollment token expires; an unused token is then replaced.",
				Type:        "string", Format: "date-time", GoExternal: "metav1.Time",
			}},
			{Name: "volumeUID", Schema: goString("uid of the identity volume (PersistentVolumeClaim) the ray enrolled "+
				"on. A different uid means the identity was lost: the old ray is revoked before a new enrollment.", 64)},
		},
		Required: []string{"ordinal"},
		GoName:   "InClusterRayStatus",
	}
	return &Schema{
		Description: "The in-cluster rays by ordinal (spec.rays, ADR-0085 decision 3.4).",
		Type:        "array",
		Items:       item,
		ListType:    "map",
		ListMapKeys: []string{"ordinal"},
	}, nil
}

// adapterSpec returns the built-in spec of an adapter kind.
func adapterSpec(doc *Document, typ string) (*Schema, error) {
	switch typ {
	case "ZeroRayIngressParametersSpec":
		return ingressParametersSpec(doc)
	default:
		return nil, fmt.Errorf("unknown adapter spec type %q", typ)
	}
}

// hostnamePattern is a lowercase DNS name of one or more labels.
const hostnamePattern = `^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*$`

// ingressParametersSpec is the spec of ZeroRayIngressParameters, the
// parameters of an IngressClass of the controller zeroray.io/ingress-controller
// (ADR-0085 decision 11). Its members are Kubernetes settings, so they are
// camelCase.
func ingressParametersSpec(doc *Document) (*Schema, error) {
	id, err := resourceID(doc, "ID of an external ray group, one that no custom resource manages. The operator "+
		"configuration must list it for the Ingress's namespace (external_ray_groups), otherwise the Ingress is "+
		"rejected.")
	if err != nil {
		return nil, err
	}
	ref := &Schema{
		Description: "The ray group of Ingresses without the annotation zeroray.io/ray-group: `name` of a RayGroup, " +
			"or `id` of an external ray group; exactly one of the two. A RayGroup is used only by Ingresses of its own " +
			"namespace (`namespace` absent means the Ingress's namespace), and an external ray group only where the " +
			"operator configuration admits the Ingress's namespace; otherwise the Ingress is rejected.",
		Type: "object",
		Properties: []*Property{
			{Name: "namespace", Schema: kubeName("Namespace of the RayGroup. Absent: the namespace of each Ingress.")},
			{Name: "name", Schema: kubeName("Name of a RayGroup.")},
			{Name: "id", Schema: id},
		},
		OneOf: [][]string{{"name"}, {"id"}},
		Validations: []Validation{{
			Rule:    "!has(self.__namespace__) || has(self.name)",
			Message: "namespace is used only together with name",
		}},
		GoName: "IngressRayGroupReference",
	}
	policies := &Schema{
		Description: "Names of the ClusterAccessPolicies that Ingresses of this class may name in zeroray.io/policy " +
			"(as cluster/<name>). Each policy's own spec.allowedNamespaces must admit the Ingress's namespace too. " +
			"AccessPolicies of the Ingress's own namespace need no entry.",
		Type:     "array",
		Items:    kubeName(""),
		ListType: "set",
		MaxItems: intNode(256),
	}
	return &Schema{
		Description: "Parameters of an IngressClass of the controller zeroray.io/ingress-controller (ADR-0085 " +
			"decision 11). Set by the cluster administrator.",
		Type: "object",
		Properties: []*Property{
			{Name: "allowedNamespaces", Schema: namespaceSelector("The namespaces whose Ingresses of this class may " +
				"publish applications. Absent admits no namespace; an empty selector admits every namespace. Ingresses " +
				"of other namespaces are rejected with an Event.")},
			{Name: "defaultRayGroupRef", Schema: ref},
			{Name: "clusterAccessPolicies", Schema: policies},
			{Name: "statusHostname", Schema: &Schema{
				Description: "Host name written to status.loadBalancer.ingress[].hostname of every accepted Ingress, " +
					"normally the public address of the data plane. Absent: the status stays empty. Never the " +
					"application's own host name, so DNS automation does not point a name at itself.",
				Type: "string", MaxLength: intNode(kubernetesNameMax), Pattern: hostnamePattern, GoValue: true,
			}},
		},
	}, nil
}
