// The CA pin of an enrollment token (IF-1 EnrollmentToken.ca_fingerprints,
// ADR-0094, FR-CON-02): what the admin UI shows with a token so that the
// ray or the data plane can pin the component CA roots.
//
// - Kind "ray": the ray setting ZERORAY_ENROLLMENT_CA_FINGERPRINTS with the
//   fingerprints separated by commas, as raytrust.ParseFingerprints reads it.
// - Kind "dataplane": the first fingerprint, the join pin
//   (dataplane.edge.joinCAFingerprint, docs/operations/certificates.md).
// - No fingerprints (a control plane older than ADR-0094): nothing.

/** The ray's environment variable for the pin (cmd/ray/README.md). */
export const rayPinVariable = "ZERORAY_ENROLLMENT_CA_FINGERPRINTS";

/** At most two roots: the one that signs, then a published one (IF-1 maxItems). */
const maxFingerprints = 2;
const hexSha256 = /^[0-9a-f]{64}$/;

export type CaPin = { kind: "ray"; line: string } | { kind: "dataplane"; pin: string };

// The contract already guarantees the pattern and at most two items
// (IF-1 maxItems 2); filtering malformed or excess values here is defensive only.

/**
 * The token's valid fingerprints in their order, lower case and without
 * duplicates. Values that are not hex SHA-256 are dropped, because the ray
 * would refuse the whole setting.
 */
export function caFingerprints(token: Readonly<Record<string, unknown>>): string[] {
  const raw = token.ca_fingerprints;
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const v of raw) {
    if (typeof v !== "string") continue;
    const fp = v.trim().toLowerCase();
    if (hexSha256.test(fp) && !out.includes(fp)) out.push(fp);
  }
  return out.slice(0, maxFingerprints);
}

/** What to show for a token, or null when it has no fingerprints or an unknown kind. */
export function caPin(token: Readonly<Record<string, unknown>>): CaPin | null {
  const fps = caFingerprints(token);
  if (fps.length === 0) return null;
  switch (token.kind) {
    case "ray":
      return { kind: "ray", line: `${rayPinVariable}=${fps.join(",")}` };
    case "dataplane":
      return { kind: "dataplane", pin: fps[0]! };
    default:
      return null;
  }
}
