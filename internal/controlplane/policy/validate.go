package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/zerorayhq/zeroray/api"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
	"github.com/zerorayhq/zeroray/internal/policy"
)

// DefaultRuleTypes are the rule types the control plane accepts when a
// policy is saved without a secret sealer: every rule type except webhook,
// including temporary_access (priority L, ADR-0069).
// With Config.Secrets the webhook rule is accepted too, because webhook
// endpoints then can hold their HMAC secret.
var DefaultRuleTypes = []string{
	policy.RuleUser, policy.RuleGroup, policy.RuleBrowser, policy.RuleBrowserMinVersion, policy.RuleOS,
	policy.RuleDateRange, policy.RuleTimePeriod, policy.RuleCountry, policy.RuleIPRange, policy.RuleMFA,
	policy.RuleTemporaryAccess,
}

func parseDocument(raw []byte) (*policy.Document, error) { return policy.Parse(raw) }

var policySchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	const name = "schema/policy.json"
	data, err := api.Schemas.ReadFile(name)
	if err != nil {
		return nil, err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	if err := c.AddResource("https://zeroray.dev/schema/policy.json", doc); err != nil {
		return nil, err
	}
	return c.Compile("https://zeroray.dev/schema/policy.json")
})

// fieldErrors collects validation errors with JSON pointers into the
// request body.
type fieldErrors []problem.FieldError

func (f *fieldErrors) add(pointer, format string, a ...any) {
	*f = append(*f, problem.FieldError{Pointer: pointer, Detail: fmt.Sprintf(format, a...)})
}

// schemaErrors validates raw against api/schema/policy.json.
func schemaErrors(raw []byte, prefix string) (fieldErrors, error) {
	s, err := policySchema()
	if err != nil {
		return nil, err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return fieldErrors{{Pointer: prefix, Detail: "document is not valid JSON"}}, nil
	}
	verr := s.Validate(inst)
	if verr == nil {
		return nil, nil
	}
	var ve *jsonschema.ValidationError
	if !errors.As(verr, &ve) {
		return nil, verr
	}
	var out fieldErrors
	var leaves func(e *jsonschema.ValidationError)
	leaves = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			out.add(prefix+"/"+strings.Join(e.InstanceLocation, "/"), "%s", e.ErrorKind)
			return
		}
		for _, c := range e.Causes {
			leaves(c)
		}
	}
	leaves(ve)
	if len(out) > 20 {
		out = out[:20]
	}
	return out, nil
}

// overlayResolver resolves sub-policies from the store, except the policy
// being saved, which resolves to its new state.
type overlayResolver struct {
	*storeResolver
	id      string
	doc     *policy.Document // nil: does not resolve
	enabled bool
	kind    string
}

func (o *overlayResolver) SubPolicy(id string) (*policy.Document, bool) {
	if id == o.id {
		if o.doc == nil || !o.enabled || o.kind != KindSubPolicy {
			return nil, false
		}
		return o.doc, true
	}
	return o.storeResolver.SubPolicy(id)
}

// checkSave validates a policy before it is stored (api/spec/policy-evaluation.md
// section 5): the schema, the rule types enabled in this phase, known
// identity providers, references, cycles, depth and parameter values; and
// for a sub-policy every policy that references it, directly or not.
func (s *Service) checkSave(ctx context.Context, id, kind string, enabled bool, raw []byte) (fieldErrors, error) {
	errs, err := schemaErrors(raw, "/document")
	if err != nil || len(errs) > 0 {
		return errs, err
	}
	doc, err := parseDocument(raw)
	if err != nil {
		errs.add("/document", "%v", err)
		return errs, nil
	}
	var idpErr error
	doc.Root.Walk(func(n *policy.Node) {
		if n.Kind != policy.KindRule {
			return
		}
		if !slices.Contains(s.ruleTypes, n.Rule) {
			errs.add("/document/root", "rule type %q is not available on this control plane; it supports %s",
				n.Rule, strings.Join(s.ruleTypes, ", "))
		}
		if n.Rule == policy.RuleWebhook && slices.Contains(s.ruleTypes, n.Rule) && idpErr == nil {
			if _, err := s.store.GetEndpoint(ctx, n.Endpoint); errors.Is(err, contracts.ErrNotFound) {
				errs.add("/document/root", "webhook endpoint %s does not exist", n.Endpoint)
			} else if err != nil {
				idpErr = err
			}
		}
		if (n.Rule == policy.RuleUser || n.Rule == policy.RuleGroup) && s.identities != nil && idpErr == nil {
			if _, err := s.identities.GetIdentityProvider(ctx, n.IDP); errors.Is(err, contracts.ErrNotFound) {
				errs.add("/document/root", "identity provider %s does not exist", n.IDP)
			} else if err != nil {
				idpErr = err
			}
		}
	})
	if idpErr != nil {
		return nil, idpErr
	}
	if len(errs) > 0 {
		return dedupe(errs), nil
	}
	ov := &overlayResolver{storeResolver: newStoreResolver(ctx, s.store), id: id, doc: doc, enabled: enabled, kind: kind}
	if _, err := policy.Compile(doc, ov); err != nil {
		if ov.err != nil {
			return nil, ov.err
		}
		errs.add("/document", "%s", strings.TrimPrefix(err.Error(), "policy: "))
		return errs, nil
	}
	if kind != KindSubPolicy {
		return nil, nil
	}
	// Re-check every policy that reaches this sub-policy.
	seen := map[string]bool{id: true}
	queue := []string{id}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		refs, err := s.store.PoliciesReferencing(ctx, cur)
		if err != nil {
			return nil, err
		}
		for _, pid := range refs {
			if seen[pid] {
				continue
			}
			seen[pid] = true
			queue = append(queue, pid)
			rec, err := s.store.GetPolicy(ctx, pid)
			if errors.Is(err, contracts.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if !rec.Enabled {
				continue
			}
			pd, err := parseDocument(rec.Document)
			if err != nil {
				continue
			}
			ov := &overlayResolver{storeResolver: newStoreResolver(ctx, s.store), id: id, doc: doc, enabled: enabled, kind: kind}
			if _, err := policy.Compile(pd, ov); err != nil {
				if ov.err != nil {
					return nil, ov.err
				}
				errs.add("/document", "policy %s (%s) would become invalid: %s", rec.ID, rec.Name, strings.TrimPrefix(err.Error(), "policy: "))
			}
		}
	}
	return errs, nil
}

func dedupe(errs fieldErrors) fieldErrors {
	var out fieldErrors
	for _, e := range errs {
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

// marshalDocument normalizes a document from the Admin API representation.
func marshalDocument(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(buf.Bytes()), nil
}
