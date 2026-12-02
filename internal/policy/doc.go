// Package policy is the pure policy evaluation library of ZeroRay (WS3,
// specification sections 5.3 and 7.2 to 7.4, api/spec/policy-evaluation.md).
//
// Input is a policy document, the sub-policies it may reference, a subject
// and an already enriched context; output is a three-valued result, the
// decision, the deciding node, a trace and the webhook calls to start. The
// package performs no I/O: it reads no files, opens no connections and keeps
// no state between calls. The control plane wraps it as the policy decision
// point (internal/controlplane/policy), which loads the documents, enriches
// the context (user agent parsing, GeoIP, webhook verdict cache) and acts on
// the webhook calls.
//
// Evaluation follows section 7.4: every node is true, false or pending; all
// is false if any child is false, else pending if any child is pending, else
// true; any is true if any child is true, else pending if any child is
// pending, else false; not inverts true and false and keeps pending. Only a
// true root allows. Non-webhook rules are evaluated before webhook rules, and
// evaluation short-circuits, so skipped nodes are absent from the trace.
//
// The subpackage useragent derives the browser and OS families from the
// User-Agent and Client Hints (ADR-0032); grant holds the IF-5 access grant
// claims and verification.
package policy
