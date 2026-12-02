import type { ButtonHTMLAttributes } from "react";

export type ButtonVariant = "primary" | "secondary" | "danger" | "ghost";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  busy?: boolean;
}

/** A button; type defaults to "button" so it never submits a form by accident. */
export function Button({ variant = "secondary", busy = false, className, type, disabled, children, ...rest }: ButtonProps) {
  return (
    <button
      type={type ?? "button"}
      className={`ok-btn ok-btn-${variant}${className ? ` ${className}` : ""}`}
      disabled={disabled || busy}
      aria-busy={busy || undefined}
      {...rest}
    >
      {children}
    </button>
  );
}
