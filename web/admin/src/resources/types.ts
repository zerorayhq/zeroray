// Declarative description of the Admin API resources. The generic list,
// detail and form pages (ResourcePages.tsx) render every area from these
// definitions, so each resource gets the same CRUD behaviour: cursor
// pagination, If-Match on change, the 412 reload-and-merge prompt and
// role-aware controls.
import type { ReactNode } from "react";
import type { Params } from "@zeroray/ui-kit";
import type { MessageKey } from "../i18n/catalog.ts";
import type { OperationId } from "../generated/operations.ts";
import type { HelpKey } from "../help.ts";

export type FieldKind = "text" | "textarea" | "pem" | "number" | "checkbox" | "select" | "lines" | "secret" | "ref" | "checks" | "datetime";

export interface Option {
  value: string;
  label: MessageKey;
}

export interface RefSource {
  /** Collection path, for example "/ray-groups". */
  collection: string;
  /** Operation used to list it; the field degrades to an ID input without permission. */
  op: OperationId;
  query?: Record<string, string>;
  label: (item: Record<string, unknown>) => string;
}

/** Form values keyed by field path. */
export type Values = Record<string, unknown>;

export interface FieldDef {
  /** Cross-field check on the current values; false shows patternMessage. */
  check?: (v: Values) => boolean;
  /** Dotted path in the API object, for example "target.host". */
  path: string;
  label: MessageKey;
  hint?: MessageKey;
  kind: FieldKind;
  options?: readonly Option[];
  ref?: RefSource;
  required?: boolean;
  /** Part of the create form (default true). */
  onCreate?: boolean;
  /** Part of the update form (default true). */
  onUpdate?: boolean;
  /** Shown only when this returns true for the current values. */
  when?: (v: Values) => boolean;
  min?: number;
  max?: number;
  minLength?: number;
  maxLength?: number;
  pattern?: RegExp;
  patternMessage?: MessageKey;
  /** An empty value is sent as null instead of being left out. */
  nullable?: boolean;
  /** Asks for confirmation with this text before an update clears the field (null in the merge patch). */
  confirmClear?: MessageKey;
  /** Asks for confirmation with this text before an update replaces a set value of the field with another. */
  confirmReplace?: MessageKey;
  /** Label of the empty choice of an optional select or reference (default "None"), also shown read-only. */
  emptyLabel?: MessageKey;
  /** Content under the field for the current values, across the whole form width (for example a warning). */
  note?: (values: Values) => ReactNode;
  /** Path of the response flag that says a write-only secret is stored. */
  secretSet?: string;
  /** Initial value on create. */
  initial?: unknown;
  inputType?: "url" | "email";
  /** Sent on create as this fixed value when the field is hidden (e.g. a required nested mode). */
}

export interface RenderContext {
  t: (key: MessageKey, params?: Params) => string;
  dt: (value: string | null | undefined) => string;
}

export interface ColumnDef<T> {
  key: string;
  header: MessageKey;
  render: (item: T, ctx: RenderContext) => ReactNode;
  /** The column that links to the detail page. */
  primary?: boolean;
}

export interface DetailDef<T> {
  label: MessageKey;
  render: (item: T, ctx: RenderContext) => ReactNode;
  when?: (item: T) => boolean;
}

export interface ActionDef<T> {
  key: string;
  label: MessageKey;
  op: OperationId;
  variant?: "danger" | "secondary";
  /** Asks for a reason before running. */
  reason?: { label: MessageKey; required: boolean };
  /** Confirmation text before running (without a reason). */
  confirm?: MessageKey;
  when?: (item: T) => boolean;
  run: (item: T, reason: string) => Promise<unknown>;
  done: MessageKey;
}

export interface FilterDef {
  param: string;
  label: MessageKey;
  /** "id" is a text input for a resource UUID, checked before the request. */
  kind: "select" | "text" | "ref" | "datetime" | "id";
  options?: readonly Option[];
  ref?: RefSource;
  initial?: string;
}

export interface ResourceDef<T = Record<string, unknown>> {
  /** Route segment, for example "applications". */
  key: string;
  collection: string;
  title: MessageKey;
  singular: MessageKey;
  help: HelpKey;
  ops: { list: OperationId; get: OperationId; create?: OperationId; update?: OperationId; remove?: OperationId };
  name: (item: T) => string;
  columns: readonly ColumnDef<T>[];
  fields: readonly FieldDef[];
  details?: readonly DetailDef<T>[];
  actions?: readonly ActionDef<T>[];
  filters?: readonly FilterDef[];
  /** Create returns a one-time secret in `token` that is shown once. */
  issuesToken?: boolean;
  /** More content of the dialog that shows the one-time token, for the created item (for example the CA pin). */
  issuedExtra?: (item: T) => ReactNode;
  /** Delete needs If-Match (mutable resources, IF-1). */
  deleteIfMatch?: boolean;
  /** Label of the delete button (for example "Revoke"). */
  deleteLabel?: MessageKey;
  /** Extra content on the detail page (for example the policy assignment). */
  extra?: (item: T, reload: () => void) => ReactNode;
  /** Extra header controls of the detail page; done shows a message and reloads. */
  headerExtra?: (item: T, done: (message: string) => void) => ReactNode;
  /** Order of the loaded rows (for example the pending queue, oldest deadline first). */
  sortRows?: (rows: readonly T[]) => T[];
  /**
   * Filter values for which the list loads every page up to a cap and then
   * orders the rows with `sort`, instead of paging with "Load more" (the
   * pending access request queue). `expected` reads the total the first
   * page reports, if any; `incomplete` is the notice shown when the cap was
   * reached with rows left ({count}: the rows loaded).
   */
  loadAll?: {
    when: (values: Readonly<Record<string, string>>) => boolean;
    sort: (rows: readonly T[]) => T[];
    expected?: (page: Readonly<Record<string, unknown>>, values: Readonly<Record<string, string>>) => number | undefined;
    incomplete: MessageKey;
  };
}
