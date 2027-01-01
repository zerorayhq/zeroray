// The CA pin of an enrollment token (ADR-0094, FR-CON-02, issue #430): the
// ray setting ZERORAY_ENROLLMENT_CA_FINGERPRINTS for a ray token, the join
// pin for a data plane token, each with a copy button. Nothing is shown for
// a token without fingerprints (a control plane older than ADR-0094).
import { CopyButton, CopyField } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { caPin } from "../resources/caPin.ts";

type Item = Record<string, unknown>;

/** In the dialog that shows a new token: a labelled field with a hint. */
export function CaPinField({ token }: { token: Item }) {
  const { t } = useI18n();
  const pin = caPin(token);
  if (!pin) return null;
  const ray = pin.kind === "ray";
  return (
    <CopyField
      label={t(ray ? "caPin.ray.label" : "caPin.dataplane.label")}
      hint={t(ray ? "caPin.ray.hint" : "caPin.dataplane.hint")}
      value={ray ? pin.line : pin.pin}
      rows={ray ? 3 : 2}
      copyLabel={t("copy.action")}
      name={t(ray ? "caPin.ray.copy" : "caPin.dataplane.copy")}
      copied={t("copy.done")}
      failed={t("copy.failed")}
      testId={ray ? "ca-pin-ray" : "ca-pin-dataplane"}
    />
  );
}

/** On the detail page, where the row already carries the label. */
export function CaPinValue({ token }: { token: Item }) {
  const { t } = useI18n();
  const pin = caPin(token);
  if (!pin) return null;
  const ray = pin.kind === "ray";
  const value = ray ? pin.line : pin.pin;
  return (
    <>
      <code className="ca-pin" data-testid="ca-pin-detail">
        {value}
      </code>{" "}
      <CopyButton
        text={value}
        label={t("copy.action")}
        name={t(ray ? "caPin.ray.copy" : "caPin.dataplane.copy")}
        copied={t("copy.done")}
        failed={t("copy.failed")}
        testId="ca-pin-detail-copy"
      />
    </>
  );
}
