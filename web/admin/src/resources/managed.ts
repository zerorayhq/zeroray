// The ownership marker `managed_by` of applications, policies and ray groups
// (IF-1 1.1.0, contract change #311, ADR-0085 decision 8, FR-ADM-03). A
// managed resource is kept in step by an external tool, such as the
// Kubernetes operator or the OpenTofu provider; the admin UI names the tool
// and its reference, and asks before it changes or deletes such a resource.
//
// The admin UI never edits the marker. No form field has a path under
// `managed_by`, so the merge patches built from the fields (form.ts) and by
// the policy editor never contain it: a partial marker, which the API would
// store as a claim that no tool made, cannot be sent.
/** The marker as the Admin API returns it (schema ManagedBy). */
export interface ManagedBy {
  tool: string;
  id?: string;
}

/** The marker of an item, or undefined when no tool claims it. */
export function managedBy(item: unknown): ManagedBy | undefined {
  if (typeof item !== "object" || item === null) return undefined;
  const m = (item as Record<string, unknown>).managed_by;
  if (typeof m !== "object" || m === null) return undefined;
  const { tool, id } = m as Record<string, unknown>;
  if (typeof tool !== "string" || tool === "") return undefined;
  return typeof id === "string" && id !== "" ? { tool, id } : { tool };
}
