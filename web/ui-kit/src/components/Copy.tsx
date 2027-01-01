// A copy button with spoken feedback, and a read-only field with such a
// button, for values an administrator pastes elsewhere (for example the
// enrollment CA pin, FR-CON-02). The result of a copy is announced in a
// polite live region (WCAG 2.1 AA, 4.1.3 Status Messages); every text comes
// from the application's catalog.
import { useId, useRef, useState } from "react";
import { Button } from "./Button.tsx";
import { copyText } from "../clipboard.ts";

export interface CopyButtonProps {
  /** The text that is copied. */
  text: string;
  /** Visible button text, for example "Copy". */
  label: string;
  /** Accessible name when several copy buttons share a page; it must contain the visible label. */
  name?: string | undefined;
  /** Announced after a successful copy. */
  copied: string;
  /** Announced when the clipboard cannot be used. */
  failed: string;
  /** Runs when the copy failed, for example to select the text for a manual copy. */
  onFailed?: (() => void) | undefined;
  testId?: string | undefined;
}

export function CopyButton(p: CopyButtonProps) {
  const [result, setResult] = useState<"copied" | "failed" | null>(null);
  const copy = async () => {
    setResult(null);
    const ok = await copyText(p.text);
    setResult(ok ? "copied" : "failed");
    if (!ok) p.onFailed?.();
  };
  return (
    <span className="ok-copy">
      <Button onClick={() => void copy()} aria-label={p.name} data-testid={p.testId}>
        {p.label}
      </Button>
      <span className={result === "failed" ? "ok-error" : "ok-hint"} role="status" aria-live="polite" data-testid={p.testId ? `${p.testId}-status` : undefined}>
        {result === "copied" ? p.copied : result === "failed" ? p.failed : ""}
      </span>
    </span>
  );
}

export interface CopyFieldProps extends Omit<CopyButtonProps, "text" | "onFailed" | "label" | "testId"> {
  /** Label of the field. */
  label: string;
  value: string;
  hint?: string | undefined;
  /** Visible button text, for example "Copy". */
  copyLabel: string;
  rows?: number | undefined;
  /** Test ID of the text area; the button gets `<testId>-copy`. */
  testId?: string | undefined;
}

/** A read-only monospace value with a copy button; a failed copy selects the text. */
export function CopyField(p: CopyFieldProps) {
  const id = useId();
  const hintId = p.hint ? `${id}-hint` : undefined;
  const area = useRef<HTMLTextAreaElement>(null);
  return (
    <div className="ok-field">
      <label htmlFor={id}>{p.label}</label>
      <textarea
        id={id}
        ref={area}
        value={p.value}
        readOnly
        rows={p.rows ?? 2}
        className="ok-mono"
        spellCheck={false}
        aria-describedby={hintId}
        data-testid={p.testId}
      />
      {p.hint ? (
        <p className="ok-hint" id={hintId}>
          {p.hint}
        </p>
      ) : null}
      <CopyButton
        text={p.value}
        label={p.copyLabel}
        name={p.name}
        copied={p.copied}
        failed={p.failed}
        onFailed={() => {
          area.current?.focus();
          area.current?.select();
        }}
        testId={p.testId ? `${p.testId}-copy` : undefined}
      />
    </div>
  );
}
