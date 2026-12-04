// Field-level errors of an Admin API problem document (IF-1 Problem.errors[]:
// a JSON pointer into the request body and the explanation in `detail`).
// Kept free of imports so node --test can load it; the types are the
// structural subsets of ProblemField (ui-kit) and FieldDef it reads.

/** A Problem.errors[] item (ui-kit ProblemField). */
interface ProblemField {
  pointer?: string;
  detail?: string;
  code?: string;
}

type ServerIssue = { kind: "server"; message: string };

/** The dotted field path a problem item points at ("/policy/x" -> "policy.x"). */
export function problemFieldPath(e: ProblemField): string {
  return (e.pointer ?? "")
    .replace(/^#?\//, "")
    .split("/")
    .map((s) => s.replace(/~1/g, "/").replace(/~0/g, "~"))
    .join(".");
}

/** The explanation of a problem item: its detail, else its code. */
export function problemFieldMessage(e: ProblemField): string {
  return e.detail ?? e.code ?? "";
}

/** One problem item as a line of text: "path: detail". */
export function problemFieldText(e: ProblemField): string {
  return [problemFieldPath(e), problemFieldMessage(e)].filter(Boolean).join(": ");
}

/** Maps problem items to the form fields they point at; the rest go to `other`. */
export function serverErrors(fields: readonly { path: string }[], errors: readonly ProblemField[]): { byField: Record<string, ServerIssue>; other: string[] } {
  const byField: Record<string, ServerIssue> = {};
  const other: string[] = [];
  for (const e of errors) {
    const ref = problemFieldPath(e);
    const field = ref === "" ? undefined : fields.find((f) => ref === f.path || ref.startsWith(`${f.path}.`));
    const message = problemFieldMessage(e);
    if (field) byField[field.path] = { kind: "server", message };
    else if (message) other.push(problemFieldText(e));
  }
  return { byField, other };
}
