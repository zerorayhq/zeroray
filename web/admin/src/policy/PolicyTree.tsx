// Visual tree editor of a policy document (section 5.8, FR-POL-06). Each
// node is a fieldset: logical links (all, any, not), sub-policy references
// and the rule types of section 7.3, with their parameters, inline schema
// errors and, after a dry-run, the node's outcome from the trace.
import { useEffect, useState } from "react";
import { Badge, Button, CheckboxGroup, NumberField, SelectField, TextAreaField, TextField, splitLines } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { MessageKey } from "../i18n/catalog.ts";
import { refs } from "../resources/defs.tsx";
import { useRefItems } from "../components/refs.tsx";
import type { RefSource } from "../resources/types.ts";
import {
  browserFamilies,
  hygieneRules,
  isObject,
  logicalKinds,
  maxHoursDefault,
  maxHoursMax,
  maxHoursMin,
  newNode,
  nodeType,
  onErrorValues,
  onPendingValues,
  osFamilies,
  ruleTypes,
  weekdays,
  type Issue,
  type Json,
  type NodeType,
  type PolicyNode,
  type RuleType,
} from "./model.ts";

export type TraceOutcome = "true" | "false" | "pending" | "skipped";

export function useIssueMessage() {
  const { t } = useI18n();
  return (i: Issue) => {
    const msg = t(`policy.issue.${i.code}` as MessageKey, i.params);
    return i.field ? `${t("policy.issue.field", { field: i.field })} ${msg}` : msg;
  };
}

function LinesInput({ label, value, onChange, hint, testId, error }: { label: string; value: unknown; onChange: (v: string[]) => void; hint?: string; testId: string; error?: string | undefined }) {
  const external = Array.isArray(value) ? (value as Json[]).map(String) : [];
  const [text, setText] = useState(external.join("\n"));
  useEffect(() => {
    if (splitLines(text).join("\n") !== external.join("\n")) setText(external.join("\n"));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [external.join("\n")]);
  return (
    <TextAreaField
      label={label}
      hint={hint}
      value={text}
      rows={Math.min(6, Math.max(2, external.length + 1))}
      monospace
      error={error}
      testId={testId}
      onChange={(v) => {
        setText(v);
        onChange(splitLines(v));
      }}
    />
  );
}

function RefSelect({ source, label, value, onChange, testId, error }: { source: RefSource; label: string; value: unknown; onChange: (v: string) => void; testId: string; error?: string | undefined }) {
  const { t } = useI18n();
  const items = useRefItems(source);
  const v = typeof value === "string" ? value : "";
  if (!items.data) {
    return <TextField label={label} hint={t("form.hint.id")} value={v} onChange={onChange} testId={testId} error={error} />;
  }
  const options = items.data.map((i) => ({ value: String(i.id), label: source.label(i) }));
  if (v && !options.some((o) => o.value === v)) options.unshift({ value: v, label: v });
  return <SelectField label={label} value={v} onChange={onChange} options={options} emptyLabel={t("form.choose")} testId={testId} error={error} />;
}

interface NodeProps {
  node: unknown;
  pointer: string;
  onChange: (node: PolicyNode) => void;
  onRemove?: (() => void) | undefined;
  onMoveUp?: (() => void) | undefined;
  onMoveDown?: (() => void) | undefined;
  issues: readonly Issue[];
  trace: ReadonlyMap<string, TraceOutcome>;
  readOnly: boolean;
  depth: number;
}

function typeLabelKey(type: NodeType): MessageKey {
  return type.startsWith("rule:") ? (`policy.rule.${type.slice(5)}` as MessageKey) : (`policy.type.${type}` as MessageKey);
}

export function NodeEditor({ node, pointer, onChange, onRemove, onMoveUp, onMoveDown, issues, trace, readOnly, depth }: NodeProps) {
  const { t } = useI18n();
  const message = useIssueMessage();
  const type = nodeType(node);
  const obj: PolicyNode = isObject(node) ? (node as PolicyNode) : {};
  const own = issues.filter((i) => i.node === pointer);
  const fieldError = (field: string) => {
    const i = own.find((x) => x.field === field || x.field?.startsWith(`${field}.`));
    return i ? message(i) : undefined;
  };
  const set = (key: string, value: Json | undefined) => {
    const next: PolicyNode = { ...obj };
    if (value === undefined) delete next[key];
    else next[key] = value;
    onChange(next);
  };
  const outcome = trace.get(pointer);
  const typeOptions = [...logicalKinds.map((k) => k as NodeType), ...ruleTypes.map((r) => `rule:${r}` as NodeType)].map((tp) => ({ value: tp, label: t(typeLabelKey(tp)) }));
  const label = typeof obj.label === "string" ? obj.label : "";
  const tid = pointer.replace(/\//g, "_");

  return (
    <fieldset className={`policy-node depth-${Math.min(depth, 4)}${outcome ? ` outcome-${outcome}` : ""}`} data-testid={`node${tid}`} data-pointer={pointer} disabled={readOnly}>
      <legend>
        {type ? t(typeLabelKey(type)) : t("policy.type.invalid")}
        {label ? <span className="node-label">{` · ${label}`}</span> : null}
        {outcome ? (
          <span className="node-outcome">
            {" "}
            <Badge tone={outcome === "true" ? "success" : outcome === "false" ? "danger" : outcome === "pending" ? "warning" : "neutral"}>{t(`policy.outcome.${outcome}`)}</Badge>
          </span>
        ) : null}
      </legend>
      <div className="node-head">
        <SelectField
          label={t("policy.nodeType")}
          value={type ?? ""}
          emptyLabel={type ? undefined : t("policy.type.invalid")}
          options={typeOptions}
          onChange={(v) => v && onChange(newNode(v as NodeType, label || undefined))}
          testId={`type${tid}`}
        />
        <TextField label={t("policy.label")} value={label} maxLength={200} onChange={(v) => set("label", v === "" ? undefined : v)} testId={`label${tid}`} error={fieldError("label")} />
        {!readOnly ? (
          <div className="node-buttons">
            {onMoveUp ? <Button onClick={onMoveUp} data-testid={`up${tid}`}>{t("policy.moveUp")}</Button> : null}
            {onMoveDown ? <Button onClick={onMoveDown} data-testid={`down${tid}`}>{t("policy.moveDown")}</Button> : null}
            {onRemove ? (
              <Button variant="danger" onClick={onRemove} data-testid={`remove${tid}`}>
                {t("policy.remove")}
              </Button>
            ) : null}
          </div>
        ) : null}
      </div>
      {own
        .filter((i) => !i.field || ["rule", "all", "any", "not"].includes(i.field) || i.code === "unknownKey")
        .map((i, n) => (
          <p key={n} className="ok-error" role="alert" data-testid="node-issue">
            {message(i)}
          </p>
        ))}
      {type === "all" || type === "any" ? (
        <LogicalChildren node={obj} kind={type} pointer={pointer} onChange={onChange} issues={issues} trace={trace} readOnly={readOnly} depth={depth} />
      ) : null}
      {type === "not" ? (
        <div className="node-children">
          <NodeEditor node={obj.not} pointer={`${pointer}/not`} onChange={(c) => set("not", c)} issues={issues} trace={trace} readOnly={readOnly} depth={depth + 1} />
        </div>
      ) : null}
      {type === "ref" ? <RefSelect source={refs.subPolicies} label={t("policy.param.ref")} value={obj.ref} onChange={(v) => set("ref", v)} testId={`ref${tid}`} error={fieldError("ref")} /> : null}
      {type && type.startsWith("rule:") ? <RuleParams rule={type.slice(5) as RuleType} node={obj} set={set} fieldError={fieldError} tid={tid} /> : null}
    </fieldset>
  );
}

function LogicalChildren({ node, kind, pointer, onChange, issues, trace, readOnly, depth }: { node: PolicyNode; kind: "all" | "any"; pointer: string; onChange: (n: PolicyNode) => void; issues: readonly Issue[]; trace: ReadonlyMap<string, TraceOutcome>; readOnly: boolean; depth: number }) {
  const { t } = useI18n();
  const [addType, setAddType] = useState<NodeType>("rule:group");
  const list = Array.isArray(node[kind]) ? (node[kind] as Json[]) : [];
  const update = (next: Json[]) => onChange({ ...node, [kind]: next });
  const tid = pointer.replace(/\//g, "_");
  return (
    <div className="node-children">
      <p className="muted">{t(kind === "all" ? "policy.allExplain" : "policy.anyExplain")}</p>
      <ol className="node-list">
        {list.map((child, i) => (
          <li key={i}>
            <NodeEditor
              node={child}
              pointer={`${pointer}/${kind}/${i}`}
              depth={depth + 1}
              issues={issues}
              trace={trace}
              readOnly={readOnly}
              onChange={(c) => update(list.map((x, j) => (j === i ? c : x)))}
              onRemove={() => update(list.filter((_, j) => j !== i))}
              onMoveUp={i > 0 ? () => update(list.map((x, j) => (j === i - 1 ? (list[i] as Json) : j === i ? (list[i - 1] as Json) : x))) : undefined}
              onMoveDown={i < list.length - 1 ? () => update(list.map((x, j) => (j === i + 1 ? (list[i] as Json) : j === i ? (list[i + 1] as Json) : x))) : undefined}
            />
          </li>
        ))}
      </ol>
      {!readOnly ? (
        <div className="node-add">
          <SelectField
            label={t("policy.addType")}
            value={addType}
            onChange={(v) => setAddType(v as NodeType)}
            options={[...logicalKinds.map((k) => k as NodeType), ...ruleTypes.map((r) => `rule:${r}` as NodeType)].map((tp) => ({ value: tp, label: t(typeLabelKey(tp)) }))}
            testId={`addtype${tid}`}
          />
          <Button onClick={() => update([...list, newNode(addType)])} data-testid={`add${tid}`}>
            {t("policy.add")}
          </Button>
        </div>
      ) : null}
    </div>
  );
}

function RuleParams({ rule, node, set, fieldError, tid }: { rule: RuleType; node: PolicyNode; set: (k: string, v: Json | undefined) => void; fieldError: (f: string) => string | undefined; tid: string }) {
  const { t } = useI18n();
  const strings = (v: unknown) => (Array.isArray(v) ? (v as Json[]).map(String) : []);
  const hygiene = hygieneRules.includes(rule) ? <p className="hygiene" data-testid="hygiene-note">{t("policy.hygiene")}</p> : null;
  switch (rule) {
    case "user":
    case "group":
      return (
        <div className="rule-params">
          <RefSelect source={refs.identityProviders} label={t("policy.param.idp")} value={node.idp} onChange={(v) => set("idp", v)} testId={`idp${tid}`} error={fieldError("idp")} />
          <LinesInput label={t(rule === "user" ? "policy.param.users" : "policy.param.groups")} hint={t(rule === "user" ? "policy.hint.users" : "policy.hint.groups")} value={node.in} onChange={(v) => set("in", v)} testId={`in${tid}`} error={fieldError("in")} />
        </div>
      );
    case "browser":
    case "os": {
      const families = rule === "browser" ? browserFamilies : osFamilies;
      return (
        <div className="rule-params">
          {hygiene}
          <CheckboxGroup
            label={t(rule === "browser" ? "policy.param.browsers" : "policy.param.os")}
            values={strings(node.in)}
            onChange={(v) => set("in", families.filter((f) => v.includes(f)))}
            options={families.map((f) => ({ value: f, label: t(`policy.family.${f}`) }))}
            error={fieldError("in")}
            testId={`in${tid}`}
          />
        </div>
      );
    }
    case "browser_min_version": {
      const min = isObject(node.min) ? node.min : {};
      return (
        <div className="rule-params">
          {hygiene}
          <p className="muted">{t("policy.hint.minVersion")}</p>
          <div className="inline-fields">
            {browserFamilies.map((f) => (
              <NumberField
                key={f}
                label={t(`policy.family.${f}`)}
                value={typeof min[f] === "number" ? (min[f] as number) : null}
                min={1}
                max={10000}
                testId={`min-${f}${tid}`}
                onChange={(v) => {
                  const next: Record<string, Json> = {};
                  for (const k of browserFamilies) {
                    const val = k === f ? v : min[k];
                    if (typeof val === "number") next[k] = val;
                  }
                  for (const [k, val] of Object.entries(min)) if (!(browserFamilies as readonly string[]).includes(k)) next[k] = val;
                  set("min", next);
                }}
              />
            ))}
          </div>
          {fieldError("min") ? <p className="ok-error" role="alert">{fieldError("min")}</p> : null}
        </div>
      );
    }
    case "date_range":
      return (
        <div className="rule-params inline-fields">
          <TextField label={t("policy.param.fromDate")} type="date" value={typeof node.from === "string" ? node.from : ""} onChange={(v) => set("from", v)} error={fieldError("from")} testId={`from${tid}`} />
          <TextField label={t("policy.param.toDate")} type="date" value={typeof node.to === "string" ? node.to : ""} onChange={(v) => set("to", v)} error={fieldError("to")} testId={`to${tid}`} />
        </div>
      );
    case "time_period":
      return (
        <div className="rule-params">
          <CheckboxGroup
            label={t("policy.param.days")}
            values={strings(node.days)}
            onChange={(v) => set("days", weekdays.filter((d) => v.includes(d)))}
            options={weekdays.map((d) => ({ value: d, label: t(`policy.day.${d}`) }))}
            error={fieldError("days")}
            testId={`days${tid}`}
          />
          <div className="inline-fields">
            <TextField label={t("policy.param.fromTime")} hint={t("policy.hint.time")} value={typeof node.from === "string" ? node.from : ""} onChange={(v) => set("from", v)} error={fieldError("from")} testId={`from${tid}`} />
            <TextField label={t("policy.param.toTime")} hint={t("policy.hint.timeTo")} value={typeof node.to === "string" ? node.to : ""} onChange={(v) => set("to", v)} error={fieldError("to")} testId={`to${tid}`} />
          </div>
        </div>
      );
    case "country":
      return (
        <div className="rule-params">
          <LinesInput label={t("policy.param.countries")} hint={t("policy.hint.countries")} value={node.in} onChange={(v) => set("in", v.map((c) => c.toUpperCase()))} testId={`in${tid}`} error={fieldError("in")} />
        </div>
      );
    case "ip_range":
      return (
        <div className="rule-params">
          <LinesInput label={t("policy.param.ranges")} hint={t("policy.hint.ranges")} value={node.in} onChange={(v) => set("in", v)} testId={`in${tid}`} error={fieldError("in")} />
        </div>
      );
    case "mfa":
      return (
        <div className="rule-params">
          <p className="muted">{t("policy.hint.mfa")}</p>
          <LinesInput label={t("policy.param.methods")} value={node.methods} onChange={(v) => set("methods", v.length ? v : undefined)} testId={`methods${tid}`} error={fieldError("methods")} />
          <LinesInput label={t("policy.param.acr")} value={node.acr} onChange={(v) => set("acr", v.length ? v : undefined)} testId={`acr${tid}`} error={fieldError("acr")} />
        </div>
      );
    case "webhook":
      return (
        <div className="rule-params">
          <RefSelect source={refs.webhookEndpoints} label={t("policy.param.endpoint")} value={node.endpoint} onChange={(v) => set("endpoint", v)} testId={`endpoint${tid}`} error={fieldError("endpoint")} />
          <div className="inline-fields">
            <SelectField
              label={t("policy.param.onPending")}
              value={typeof node.on_pending === "string" ? node.on_pending : ""}
              onChange={(v) => set("on_pending", v || undefined)}
              options={onPendingValues.map((v) => ({ value: v, label: t(`policy.verdict.${v}`) }))}
              emptyLabel={t("policy.default", { value: t("policy.verdict.pending") })}
              error={fieldError("on_pending")}
              testId={`onpending${tid}`}
            />
            <SelectField
              label={t("policy.param.onError")}
              value={typeof node.on_error === "string" ? node.on_error : ""}
              onChange={(v) => set("on_error", v || undefined)}
              options={onErrorValues.map((v) => ({ value: v, label: t(`policy.verdict.${v}`) }))}
              emptyLabel={t("policy.default", { value: t("policy.verdict.deny") })}
              error={fieldError("on_error")}
              testId={`onerror${tid}`}
            />
          </div>
        </div>
      );
    case "temporary_access":
      // Priority L (FR-POL-08, ADR-0069): true while the user holds an
      // approved temporary grant; makes the application requestable.
      return (
        <div className="rule-params">
          <p className="muted" data-testid="temporary-access-note">
            {t("policy.hint.temporaryAccess")}
          </p>
          <NumberField
            label={t("policy.param.maxHours")}
            hint={t("policy.hint.maxHours", { min: maxHoursMin, max: maxHoursMax, default: maxHoursDefault })}
            value={typeof node.max_hours === "number" ? node.max_hours : null}
            min={maxHoursMin}
            max={maxHoursMax}
            onChange={(v) => set("max_hours", v === null || Number.isNaN(v) ? undefined : v)}
            error={fieldError("max_hours")}
            testId={`maxhours${tid}`}
          />
        </div>
      );
  }
}
