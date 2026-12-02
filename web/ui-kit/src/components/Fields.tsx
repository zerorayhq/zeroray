// Form fields with a visible label, an optional hint and an error message,
// wired with aria-describedby and aria-invalid (WCAG 2.1 AA).
import { useId, type ReactNode } from "react";

interface BaseProps {
  label: string;
  hint?: string | undefined;
  error?: string | undefined;
  required?: boolean | undefined;
  disabled?: boolean | undefined;
  /** Marker after required labels, from the application's catalog. */
  requiredMark?: string | undefined;
  testId?: string | undefined;
}

function useDescribed(hint?: string, error?: string) {
  const id = useId();
  const hintId = hint ? `${id}-hint` : undefined;
  const errorId = error ? `${id}-error` : undefined;
  const describedBy = [hintId, errorId].filter(Boolean).join(" ") || undefined;
  return { id, hintId, errorId, describedBy };
}

function Frame(props: { id: string; label: string; required?: boolean | undefined; requiredMark?: string | undefined; hint?: string | undefined; hintId?: string | undefined; error?: string | undefined; errorId?: string | undefined; children: ReactNode; inline?: boolean }) {
  return (
    <div className={`ok-field${props.inline ? " ok-field-inline" : ""}${props.error ? " ok-field-invalid" : ""}`}>
      {props.inline ? props.children : null}
      <label htmlFor={props.id}>
        {props.label}
        {props.required && props.requiredMark ? (
          <span className="ok-required" aria-hidden="true">
            {` ${props.requiredMark}`}
          </span>
        ) : null}
      </label>
      {props.inline ? null : props.children}
      {props.hint ? (
        <p className="ok-hint" id={props.hintId}>
          {props.hint}
        </p>
      ) : null}
      {props.error ? (
        <p className="ok-error" id={props.errorId} role="alert">
          {props.error}
        </p>
      ) : null}
    </div>
  );
}

export interface TextFieldProps extends BaseProps {
  value: string;
  onChange: (value: string) => void;
  type?: "text" | "password" | "url" | "email" | "datetime-local" | "date" | "time" | "search";
  placeholder?: string | undefined;
  maxLength?: number | undefined;
  pattern?: string | undefined;
  autoComplete?: string | undefined;
}

export function TextField(p: TextFieldProps) {
  const d = useDescribed(p.hint, p.error);
  return (
    <Frame id={d.id} label={p.label} required={p.required} requiredMark={p.requiredMark} hint={p.hint} hintId={d.hintId} error={p.error} errorId={d.errorId}>
      <input
        id={d.id}
        type={p.type ?? "text"}
        value={p.value}
        onChange={(e) => p.onChange(e.target.value)}
        required={p.required}
        disabled={p.disabled}
        placeholder={p.placeholder}
        maxLength={p.maxLength}
        autoComplete={p.autoComplete ?? "off"}
        aria-invalid={p.error ? true : undefined}
        aria-describedby={d.describedBy}
        data-testid={p.testId}
      />
    </Frame>
  );
}

export interface NumberFieldProps extends BaseProps {
  value: number | null;
  onChange: (value: number | null) => void;
  min?: number | undefined;
  max?: number | undefined;
}

export function NumberField(p: NumberFieldProps) {
  const d = useDescribed(p.hint, p.error);
  return (
    <Frame id={d.id} label={p.label} required={p.required} requiredMark={p.requiredMark} hint={p.hint} hintId={d.hintId} error={p.error} errorId={d.errorId}>
      <input
        id={d.id}
        type="number"
        inputMode="numeric"
        value={p.value === null || Number.isNaN(p.value) ? "" : String(p.value)}
        min={p.min}
        max={p.max}
        onChange={(e) => p.onChange(e.target.value === "" ? null : Number(e.target.value))}
        required={p.required}
        disabled={p.disabled}
        aria-invalid={p.error ? true : undefined}
        aria-describedby={d.describedBy}
        data-testid={p.testId}
      />
    </Frame>
  );
}

export interface TextAreaFieldProps extends BaseProps {
  value: string;
  onChange: (value: string) => void;
  rows?: number;
  monospace?: boolean;
  placeholder?: string | undefined;
}

export function TextAreaField(p: TextAreaFieldProps) {
  const d = useDescribed(p.hint, p.error);
  return (
    <Frame id={d.id} label={p.label} required={p.required} requiredMark={p.requiredMark} hint={p.hint} hintId={d.hintId} error={p.error} errorId={d.errorId}>
      <textarea
        id={d.id}
        value={p.value}
        rows={p.rows ?? 4}
        className={p.monospace ? "ok-mono" : undefined}
        onChange={(e) => p.onChange(e.target.value)}
        required={p.required}
        disabled={p.disabled}
        placeholder={p.placeholder}
        spellCheck={p.monospace ? false : undefined}
        aria-invalid={p.error ? true : undefined}
        aria-describedby={d.describedBy}
        data-testid={p.testId}
      />
    </Frame>
  );
}

export interface SelectOption {
  value: string;
  label: string;
}

export interface SelectFieldProps extends BaseProps {
  value: string;
  onChange: (value: string) => void;
  options: readonly SelectOption[];
  /** Label of an empty first option; omit for no empty option. */
  emptyLabel?: string | undefined;
}

export function SelectField(p: SelectFieldProps) {
  const d = useDescribed(p.hint, p.error);
  return (
    <Frame id={d.id} label={p.label} required={p.required} requiredMark={p.requiredMark} hint={p.hint} hintId={d.hintId} error={p.error} errorId={d.errorId}>
      <select
        id={d.id}
        value={p.value}
        onChange={(e) => p.onChange(e.target.value)}
        required={p.required}
        disabled={p.disabled}
        aria-invalid={p.error ? true : undefined}
        aria-describedby={d.describedBy}
        data-testid={p.testId}
      >
        {p.emptyLabel !== undefined ? <option value="">{p.emptyLabel}</option> : null}
        {p.options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </Frame>
  );
}

export interface CheckboxFieldProps extends BaseProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
}

export function CheckboxField(p: CheckboxFieldProps) {
  const d = useDescribed(p.hint, p.error);
  return (
    <Frame inline id={d.id} label={p.label} hint={p.hint} hintId={d.hintId} error={p.error} errorId={d.errorId}>
      <input
        id={d.id}
        type="checkbox"
        checked={p.checked}
        onChange={(e) => p.onChange(e.target.checked)}
        disabled={p.disabled}
        aria-describedby={d.describedBy}
        data-testid={p.testId}
      />
    </Frame>
  );
}

export interface CheckboxGroupProps extends BaseProps {
  values: readonly string[];
  onChange: (values: string[]) => void;
  options: readonly SelectOption[];
}

/** A set of checkboxes in a fieldset with a legend. */
export function CheckboxGroup(p: CheckboxGroupProps) {
  const id = useId();
  return (
    <fieldset className={`ok-field ok-checkbox-group${p.error ? " ok-field-invalid" : ""}`} aria-describedby={p.error ? `${id}-error` : undefined} data-testid={p.testId}>
      <legend>
        {p.label}
        {p.required && p.requiredMark ? <span className="ok-required" aria-hidden="true">{` ${p.requiredMark}`}</span> : null}
      </legend>
      <div className="ok-checkbox-options">
        {p.options.map((o) => (
          <label key={o.value} className="ok-check">
            <input
              type="checkbox"
              checked={p.values.includes(o.value)}
              disabled={p.disabled}
              onChange={(e) =>
                p.onChange(e.target.checked ? [...p.values, o.value] : p.values.filter((v) => v !== o.value))
              }
            />
            {o.label}
          </label>
        ))}
      </div>
      {p.hint ? <p className="ok-hint">{p.hint}</p> : null}
      {p.error ? (
        <p className="ok-error" id={`${id}-error`} role="alert">
          {p.error}
        </p>
      ) : null}
    </fieldset>
  );
}

/** Splits a "one value per line" text into values, dropping blank lines. */
export function splitLines(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter((s) => s !== "");
}
