// Read-only rendering of field values and common cells.
import type { ReactNode } from "react";
import { Badge, mergePatch, type Tone } from "@zeroray/ui-kit";
import type { FieldDef, RenderContext } from "./types.ts";
import { RefLabel } from "../components/refs.tsx";

export function displayValue(f: FieldDef, item: Record<string, unknown>, ctx: RenderContext): ReactNode {
  const v = mergePatch.getPath(item, f.path);
  if (v === undefined || v === null || v === "" || (Array.isArray(v) && v.length === 0)) return ctx.t(f.emptyLabel ?? "common.empty");
  switch (f.kind) {
    case "checkbox":
      return v === true ? ctx.t("common.yes") : ctx.t("common.no");
    case "select":
    case "checks": {
      const list = Array.isArray(v) ? v : [v];
      return list.map((x) => {
        const o = f.options?.find((opt) => opt.value === x);
        return o ? ctx.t(o.label) : String(x);
      }).join(", ");
    }
    case "ref":
      return f.ref ? <RefLabel source={f.ref} id={String(v)} /> : String(v);
    case "pem":
      return <pre className="pem" tabIndex={0}>{String(v)}</pre>;
    case "datetime":
      return ctx.dt(String(v));
    default:
      return Array.isArray(v) ? v.join(", ") : String(v);
  }
}

const tones: Record<string, Tone> = {
  online: "success",
  healthy: "success",
  valid: "success",
  active: "success",
  complete: "success",
  allow: "success",
  success: "success",
  offline: "danger",
  down: "danger",
  failed: "danger",
  expired: "danger",
  revoked: "danger",
  critical: "danger",
  deny: "danger",
  failure: "danger",
  degraded: "warning",
  expiring: "warning",
  draining: "warning",
  warning: "warning",
  pending: "warning",
  recording: "info",
  info: "info",
};

export function StateBadge({ value, label }: { value: string; label: string }) {
  return <Badge tone={tones[value] ?? "neutral"}>{label}</Badge>;
}
