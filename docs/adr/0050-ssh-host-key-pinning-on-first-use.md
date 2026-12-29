# ADR-0050: SSH host key pinning on first use

- **Status:** accepted
- **Date:** 2026-11-26
- **Workstream:** WS0 (contracts-architect)
- **Issue:** #138; implemented by WS5, WS4, WS1, WS3, WS6 and WS9
- **Amended:** 2026-12-03 by #60 (decision 12, report bound to the ray configuration revision)

## Context

Section 5.6 requires that "host keys are pinned per application on first use and changes are blocked". Before
this change:

- IF-1 already had a read-only `remote.ssh_host_key`.
- IF-5 already carried a pinned key in the signed stream parameters (`RemoteParameters.ssh_host_key`).
- No channel existed to report a learned key to the control plane.

ADR-0029 decision 7 therefore left trust on first use open. This ADR replaces that decision and leaves the rest
of ADR-0029 unchanged.

The pin is persistent, security-relevant control plane state. It is the first such state that arrives through
the relayed telemetry path. Section 8 treats the data plane as the component most likely to be compromised, so
the relay must not be trusted with the report's content or its attribution.

## Decision

1. **Learning the key.** For an SSH stream, the ray performs its own SSH key exchange with the target
   before it starts guacd, and never trusts a key that guacd reports. It passes the learned key to guacd as
   `host-key`, so guacd cannot accept another key during the same stream.
2. **Pinned key present.** When the signed parameters carry `ssh_host_key` and the target presents another key,
   the ray refuses the stream before guacd starts:
   - with `STREAM_REJECT_CODE_HOST_KEY_MISMATCH`;
   - with the audit event `system.host_key_mismatch` (outcome `failure`, `detected_by: ray_refusal`, the
     presented and the pinned fingerprints).

   The browser sees close code `4502` (IF-7 section 5). The user has no override; only an administrator can
   change the pin (decision 7).
3. **Signed report.** When the parameters carry no key, the stream proceeds with the learned key. After
   `StreamAccept`, the ray sends one IF-3 `SshHostKeyReport` per stream. The report holds:
   - `application_id`, `grant_jti`, `host_key` and `observed_at`;
   - `certificate_serial`, the serial of its tunnel client certificate;
   - `signature`, an ECDSA P-256 SHA-256 signature by that certificate's key over a length-prefixed encoding
     of all the other fields, under the context `zeroray/ssh-host-key-report/v1`.

   The control plane verifies the signature against the certificate it issued, so neither a forged report nor
   a changed key can come from the data plane. `internal/contracts/hostkey` implements the signing input and
   the verification, so that the two ends cannot drift apart.
4. **Relay (data plane).** The data plane accepts a report only for a remote stream it opened on a tunnel to
   that ray with the same `application_id` and a grant with that `jti`. It relays the report unchanged as
   IF-2 `TelemetryEvent.ssh_host_key_report`, with `relayed_from_ray_id` taken from the tunnel's client
   certificate.
5. **Pinning rules (control plane).** These are listed in full on the IF-2 `SshHostKeyReport`. The control
   plane pins only if all of the following hold:
   - The signature verifies with the P-256 key of the issued certificate named by `certificate_serial`. That
     certificate belongs to `relayed_from_ray_id`, is not revoked, and was valid at `observed_at`.
     WS1 reads it through `contracts.IssuedCertificateLookup`, which WS11 implements on its issued
     certificates. The lookup also returns certificates superseded by a renewal, so a report signed just
     before a renewal still verifies. Such a report is accepted only when its `observed_at` is before the
     supersession plus 60 seconds. A superseded certificate does not stay usable until its expiry.
   - The serial is written as lower-case hex of its big-endian bytes, two digits per byte, the form WS11
     stores and lists in `TrustBundle.revoked_certificate_serials` (`hostkey.SerialHex`).
   - The ray is not revoked and is a member of the application's ray group.
   - `grant_jti` names a grant issued for the application whose `cg` equals that group. The grant's `exp` plus
     30 seconds has not passed at arrival, and its `iat` is later than the application's last pin reset (a
     clear, a target host or port change, or a protocol change). A report from a stream that started before
     the reset therefore cannot pin the old target's key, except in the two accepted windows named under
     residual risk (an overlapping reset transaction and ray configuration lag). WS1 reads the grant through
     `contracts.GrantLookup`, which WS3 implements on its grant records. The grant's recorded issue time and the
     reset time are both taken from the database clock, so they are compared without skew allowance. WS3
     records a database clock read (`SELECT now()` in its own statement) taken before the decision reads the
     application, not `now()` of the transaction that records the grant (`contracts.IssuedGrant.IssuedAt`);
     WS1 records `clock_timestamp()` at the write of the reset (#164).
   - When the report carries a `config_revision`, it is not lower than the application's pin reset revision
     (decision 12).
   - `observed_at` lies between the grant's `iat` minus 30 seconds and the report's arrival plus 30 seconds.
     This allows for ray clock skew, and it stops a report from being stamped into a certificate's
     validity window that does not match when the stream ran.
   - `host_key` passes `hostkey.Parse`, and the application is an SSH application.

   The pin is a conditional write that succeeds only while the key is still unset (`... WHERE ssh_host_key IS
   NULL`), so the first valid report wins across control plane replicas. A successful pin sets `source:
   first_use`, writes `system.host_key_pin` (actor: the ray; target: the application) and publishes a
   revision. Later streams then carry the key in their signed parameters.
6. **Reports that disagree.** A valid report whose key equals the pin changes nothing. A valid report with a
   different key also changes nothing, but writes `system.host_key_mismatch` with `detected_by: report` and
   component `controlplane`, at most one per application per 10 minutes. A refusal at the ray
   (decision 2) carries `detected_by: ray_refusal`. This catches a man in the middle on one of several first-use streams (decision 9). A report that
   fails a check is dropped and logged with the failed check, and writes no audit event, so neither a ray
   nor a data plane can flood the audit trail.
7. **Who may change a pin.** Writing applications is limited to System Administrators (section 5.9), and so is
   changing a pin, through `PATCH /applications/{id}` with `remote.ssh_host_key`:
   - absent leaves the pin alone;
   - `null` clears it, and the next connection pins again;
   - `{public_key}` replaces it, with `source: admin`.

   Clearing and replacing are audited as `admin.update` with the old and new fingerprints. Go clients get
   `nullable.Nullable` for this field, so leaving it unset never sends `null`. `ApplicationCreate` takes no key;
   an administrator who wants no first-use window creates the application disabled, sets the key with `PATCH`,
   then enables it.
8. **Key format.** The accepted key types are `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`,
   `ecdsa-sha2-nistp521` and `ssh-rsa`. `rsa-sha2-*` are signature algorithms, not key types. The rules, in
   `hostkey.Parse`, apply to `PATCH` (422 on failure) and to reports (dropped):
   - at most 16384 bytes;
   - the key type inside the blob equals the prefix;
   - an ECDSA point has the curve's length and lies on the curve;
   - an RSA exponent is odd, at least 3 and below 2^31, and the modulus is odd;
   - the blob parses with no trailing data;
   - RSA keys have at least 2048 bits.

   The fingerprint is OpenSSH SHA-256.
9. **Resets.** When an update changes the target host or port, or changes the protocol away from `ssh`, the
   pinned key is cleared, as stored credentials are by ADR-0023. A key supplied in the same request is pinned
   instead. The audit event carries `details.ssh_host_key_cleared = "target_changed"` when no key remains. The
   time of every reset is recorded as the application's last pin reset (decision 5).
10. **Window before the first pin.** Until the revision with the pin arrives, other streams may also run without
    a pinned key. Each learns its own key and reports it. Only the first valid report pins; every later stream
    is checked against that key, and a disagreeing report is audited (decision 6). This is the accepted trust on
    first use risk, and decision 7 describes how to avoid it.
11. **Negotiated key type (amendment, #71).** guacd 1.6 sets no host key algorithm preference, so its libssh2
    negotiates ECDSA before Ed25519 before RSA and refuses a `host-key` of any other type. A correct pin of
    another type (for example an `ssh-ed25519` pin on a default OpenSSH host that also has an ECDSA key) would
    then fail every session. Therefore:
    - With a pinned key, the ray's own key exchange offers only the host key algorithms of the pinned type
      (for `ssh-rsa`: `rsa-sha2-512`, `rsa-sha2-256`, `ssh-rsa`) and compares the key it receives. A target
      that has no key of that type presents its key in the default order, which mismatches (decision 2).
      Before first use the ray keeps the default order, so the learned key has the type guacd negotiates.
    - The ray image preloads a small ZeroRay library (`deploy/ray/hostkey-pref`) into guacd only. It reads the
      key type of the SSH plugin's `host-key` argument and sets libssh2's `LIBSSH2_METHOD_HOSTKEY`
      preference to the same algorithms before the handshake. guacd and libssh2 stay unmodified.
    - The library can only narrow the negotiation. guacd still compares the presented key with `host-key`, so
      a guacd without the library (a separately run upstream image) fails closed on such a pin as before,
      and the operator pins the target's ECDSA key instead.
    - If the real `guac_user_parse_args_string` cannot be found, the library aborts the guacd connection process.
      Returning no arguments would leave `host-key` empty, and guacd would then skip verification.

    **Alternatives considered:**
    - *Patching and rebuilding guacamole-server.* This is the cleanest change in code, but the ray image would
      build guacd and its protocol stacks (FreeRDP, libvncclient, libssh2) itself instead of using the pinned
      upstream image. That means a longer and more fragile multi-architecture build, plus a modified guacd to
      track and to describe in the licence notice.
    - *An upstream guacd parameter.* guacd 1.6.0 has no parameter for the host key algorithm. Its only libssh2
      method preferences are the FIPS key exchange and cipher lists.
    - *Operator workaround only.* The administrator pins the key type that guacd negotiates (ECDSA on a
      default OpenSSH host). Pins could not follow the target's preferred key, an RSA or Ed25519 pin would be
      unusable on a host that also has ECDSA, and the ray would keep a dedicated refusal path. This stays the
      fallback for a guacd without the library.
    - *Rewriting the key exchange in a proxy between guacd and the target.* This is impossible, because both
      KEXINIT messages are part of the signed exchange hash.

    **Cost:** the library depends on four details of guacd 1.6.0:
    - the libguac symbol `guac_user_parse_args_string` and its signature, under soname `libguac.so.25`;
    - the SSH plugin's argument name `host-key`;
    - the plugin calling `libssh2_session_handshake`;
    - the libssh2 soname `libssh2.so.1` and `LIBSSH2_METHOD_HOSTKEY`.

    The build stage fails when a symbol, a soname or the argument name is missing. Every guacd upgrade still
    re-checks the library against the new source and reruns the real-guacd SSH pin test
    (`internal/ray/remote/README.md`). The Dockerfile notes this next to `GUACAMOLE_SERVER_VERSION` (until the ADR-0035 amendment of 2026-12-11,
    `GUACD_IMAGE`); the k3d job runs that test against the built ray image (`deploy/ci/guacd-hostkey-check.sh`).
12. **Report bound to the configuration revision (#60).** The ray dials an SSH target from the
    `RayApplication` entry of its own signed `RayConfig`, so a grant issued after a reset does not prove that
    the stream reached the new target (residual risk below). The report therefore carries the revision the
    target came from:
    - IF-3 and IF-2 `SshHostKeyReport.config_revision` (field 7, additive) is the `RayConfig.revision` of
      the configuration from which the ray took the application's entry for this stream, captured together
      with that entry, never a revision applied later.
    - When `config_revision` is not 0, the signing input uses the context `zeroray/ssh-host-key-report/v2`
      and appends `config_revision` as 8-byte big-endian after `observed_at` (`hostkey.SigningInput`).
      The context differs from v1, so a data plane that strips or changes the field breaks the signature.
      With `config_revision` 0 the input is the v1 input, byte for byte.
    - The data plane relays the field unchanged.
    - The control plane keeps, per application, the pin reset revision: the configuration revision
      published by the transaction that records the reset (and by the one that creates the application).
      Revisions commit in order under one lock and a ray configuration of revision N reflects every change
      committed with a revision up to N, so every configuration from that revision on carries the target
      after the reset. A report whose `config_revision` is lower than the pin reset revision is dropped like
      any report that fails a check.
    - A report with `config_revision` 0 comes from a ray built before this field and is checked without this
      rule, so the residual windows below stay open for such rays only. Requiring the field is a later,
      breaking change once all supported rays send it.
    - The grant rule of decision 5 stays: it still bounds which streams may report at all.

## Consequences

- **WS5:**
  - key exchange before guacd;
  - the signed report after accept, using `hostkey.SigningInput`, with `config_revision` (decision 12);
  - refusal with `HOST_KEY_MISMATCH` and the `system.host_key_mismatch` event.
- **WS5 (tunnel server, `internal/dataplane/tunnelserver`, section 10):** the relay, accepted only for the
  stream's own tunnel, application and grant, with the certificate identity.
- **WS1:**
  - the pinning rules with `hostkey.Verify` and `hostkey.Parse`, and the conditional write;
  - the disagreement audit and its rate limit;
  - `PATCH` handling and resets with their timestamp and their pin reset revision (decision 12);
  - the revision.
- **WS3:** `contracts.GrantLookup`, and the pinned key in the signed parameters.
- **WS11:** `contracts.IssuedCertificateLookup`, including superseded certificates.
- **WS6:** guacd `host-key`; the host key preference library of decision 11, preloaded by the ray image
  (WS12, `deploy/ray`).
- **WS9:** rendering of the two new actions.
- **WS13:** end-to-end verification that:
  - a mismatch is refused;
  - a forged or replayed report does not pin: wrong signature, foreign or expired `grant_jti`, a grant issued
    before a reset.
- ADR-0029 decision 7 no longer applies.
- **Residual risk:** a compromised ray of the application's group can still report a key of its choice on
  first use. It already sits on the path to the target, so this adds nothing to what such a ray can do.
- **Residual risk (accepted, #164):** a grant issued after a reset can still carry a stream to the old target,
  so the old target's key can pin, in two windows:
  - *Reset transaction overlap.* A reset whose transaction starts before a decision reads the database clock
    and commits after that decision read the application lets the decision's grant look newer than the reset.
    This window is the length of the reset transaction. WS1 can shrink it by stamping the reset with
    `clock_timestamp()` as the last statement before commit.
  - *Ray configuration lag.* A ray that has not yet applied the configuration revision after the
    reset still dials the old target from its own signed configuration, and its valid report of that target's
    key carries a grant issued after the reset. This window lasts until the ray applies the new revision.

  Both fail closed: the new target's key mismatches, sessions are denied, and an administrator clears the pin.
  Decision 12 (enforced since #123) closes both windows for reports that carry `config_revision`: a ray that dials
  the old target runs a configuration older than the reset revision, whatever the grant's issue time. They stay
  open for rays that do not send the field yet.

## Amendment of 2026-12-29: clock read with the application (#409, ADR-0089 decision 3)

The database clock reading of decision 5 is now `now()` of the statement that reads the application
(`adminapi.Reader.GetApplicationAt`) instead of a separate `SELECT now()` before it. `now()` is taken when
that statement starts, before it reads the application row, so the recorded issue time is still a database
clock reading taken before the decision read the application, and the comparison with the reset time keeps
needing no skew allowance.
