import { useEffect, useRef, type ReactNode } from "react";

export type Tone = "info" | "success" | "warning" | "danger" | "neutral";

export function Alert({ tone = "info", title, children, testId }: { tone?: Tone; title?: string; children?: ReactNode; testId?: string }) {
  return (
    <div className={`ok-alert ok-alert-${tone}`} role={tone === "danger" || tone === "warning" ? "alert" : "status"} data-testid={testId}>
      {title ? <p className="ok-alert-title">{title}</p> : null}
      {children}
    </div>
  );
}

export function Badge({ tone = "neutral", children }: { tone?: Tone; children: ReactNode }) {
  return <span className={`ok-badge ok-badge-${tone}`}>{children}</span>;
}

export function Spinner({ label }: { label: string }) {
  return (
    <div className="ok-spinner" role="status" aria-live="polite">
      <span className="ok-spinner-dot" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export interface DialogProps {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
  actions: ReactNode;
  testId?: string;
  wide?: boolean;
}

/**
 * A modal dialog on the native <dialog> element: focus moves into it, Escape
 * closes it and the rest of the page is inert while it is open.
 */
export function Dialog({ open, title, onClose, children, actions, testId, wide }: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      className={`ok-dialog${wide ? " ok-dialog-wide" : ""}`}
      aria-labelledby={testId ? `${testId}-title` : undefined}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      data-testid={testId}
    >
      {open ? (
        <>
          <h2 id={testId ? `${testId}-title` : undefined}>{title}</h2>
          <div className="ok-dialog-body">{children}</div>
          <div className="ok-dialog-actions">{actions}</div>
        </>
      ) : null}
    </dialog>
  );
}
