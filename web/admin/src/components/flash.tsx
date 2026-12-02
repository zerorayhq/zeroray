// A one-shot status message carried across a navigation ("Created", "Deleted").
import { useEffect, useState } from "react";
import { Alert } from "@zeroray/ui-kit";

let pending: string | null = null;

export function setFlash(message: string): void {
  pending = message;
}

export function Flash() {
  const [message] = useState(() => {
    const m = pending;
    pending = null;
    return m;
  });
  const [visible, setVisible] = useState(message !== null);
  useEffect(() => {
    if (!message) return;
    const timer = window.setTimeout(() => setVisible(false), 8000);
    return () => window.clearTimeout(timer);
  }, [message]);
  return visible && message ? (
    <Alert tone="success" testId="flash">
      <p>{message}</p>
    </Alert>
  ) : null;
}
