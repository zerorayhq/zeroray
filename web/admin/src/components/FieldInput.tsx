// Renders one FieldDef as the matching ui-kit field.
import { CheckboxField, CheckboxGroup, NumberField, SelectField, TextAreaField, TextField } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { FieldDef } from "../resources/types.ts";
import type { ValidationIssue } from "../resources/form.ts";
import { useRefItems } from "./refs.tsx";

export function useIssueText() {
  const { t } = useI18n();
  return (issue: ValidationIssue | undefined, field: FieldDef): string | undefined => {
    if (!issue) return undefined;
    switch (issue.kind) {
      case "required":
        return t("form.error.required");
      case "pattern":
        return field.patternMessage ? t(field.patternMessage) : t("form.error.pattern");
      case "min":
        return t("form.error.min", { min: issue.min });
      case "max":
        return t("form.error.max", { max: issue.max });
      case "minLength":
        return t("form.error.minLength", { min: issue.min });
      case "maxLength":
        return t("form.error.maxLength", { max: issue.max });
      case "server":
        return issue.message || t("form.error.server");
    }
  };
}

export interface FieldInputProps {
  field: FieldDef;
  value: unknown;
  onChange: (value: unknown) => void;
  issue?: ValidationIssue | undefined;
  disabled?: boolean;
  /** The stored resource, for write-only secret flags. */
  item?: Record<string, unknown> | undefined;
  mode: "create" | "update";
}

export function FieldInput({ field: f, value, onChange, issue, disabled, item, mode }: FieldInputProps) {
  const { t } = useI18n();
  const issueText = useIssueText();
  const refs = useRefItems(f.kind === "ref" ? f.ref : undefined);
  const common = {
    label: t(f.label),
    hint: f.hint ? t(f.hint) : undefined,
    error: issueText(issue, f),
    required: f.required && !(f.kind === "secret" && mode === "update"),
    requiredMark: t("form.requiredMark"),
    disabled,
    testId: `field-${f.path}`,
  };
  switch (f.kind) {
    case "checkbox":
      return <CheckboxField {...common} checked={value === true} onChange={onChange} />;
    case "number":
      return <NumberField {...common} value={typeof value === "number" ? value : null} onChange={onChange} min={f.min} max={f.max} />;
    case "textarea":
    case "pem":
      return <TextAreaField {...common} value={String(value ?? "")} onChange={onChange} monospace={f.kind === "pem"} rows={f.kind === "pem" ? 6 : 3} />;
    case "lines":
      return <TextAreaField {...common} hint={[common.hint, t("form.hint.lines")].filter(Boolean).join(" ")} value={String(value ?? "")} onChange={onChange} rows={3} monospace />;
    case "select":
      return (
        <SelectField
          {...common}
          value={String(value ?? "")}
          onChange={onChange}
          options={(f.options ?? []).map((o) => ({ value: o.value, label: t(o.label) }))}
          emptyLabel={f.required ? (value ? undefined : t("form.choose")) : t(f.emptyLabel ?? "form.none")}
        />
      );
    case "checks":
      return (
        <CheckboxGroup
          {...common}
          values={Array.isArray(value) ? (value as string[]) : []}
          onChange={onChange}
          options={(f.options ?? []).map((o) => ({ value: o.value, label: t(o.label) }))}
        />
      );
    case "ref": {
      const items = refs.data;
      if (!items) {
        return <TextField {...common} value={String(value ?? "")} onChange={onChange} hint={[common.hint, t("form.hint.id")].filter(Boolean).join(" ")} />;
      }
      const options = items.map((i) => ({ value: String(i.id), label: f.ref ? f.ref.label(i) : String(i.id) }));
      const v = String(value ?? "");
      if (v && !options.some((o) => o.value === v)) options.unshift({ value: v, label: v });
      return <SelectField {...common} value={v} onChange={onChange} options={options} emptyLabel={f.required && v ? undefined : f.required ? t("form.choose") : t(f.emptyLabel ?? "form.none")} />;
    }
    case "secret": {
      const stored = f.secretSet && item ? lookup(item, f.secretSet) === true : false;
      const hint = mode === "update" ? (stored ? t("form.secret.stored") : t("form.secret.notStored")) : common.hint;
      return <TextField {...common} hint={hint} type="password" value={String(value ?? "")} onChange={onChange} autoComplete="new-password" />;
    }
    case "datetime":
      return <TextField {...common} type="datetime-local" value={String(value ?? "")} onChange={onChange} />;
    default:
      return <TextField {...common} type={f.inputType ?? "text"} value={String(value ?? "")} onChange={onChange} maxLength={f.maxLength} />;
  }
}

function lookup(obj: Record<string, unknown>, path: string): unknown {
  let cur: unknown = obj;
  for (const p of path.split(".")) {
    if (typeof cur !== "object" || cur === null) return undefined;
    cur = (cur as Record<string, unknown>)[p];
  }
  return cur;
}
