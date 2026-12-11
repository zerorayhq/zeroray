# Trust model and limits

Who reads this: administrators deciding whether ZeroRay fits a use case, and anyone reviewing its security.
It states, in one place, what ZeroRay does **not** guarantee and how to narrow each limit. The design and
the full threat analysis are in the specification (section 8, trust boundaries) and the
[threat-model review](threat-model.md); this page summarises the boundaries an operator must know and
links to the decisions behind them. These are boundaries of the design, not defects.

## 1. Browser and operating system rules are not device attestation

The rules `browser`, `browser_min_version` and `os` (IF-9) read the browser family, its version and the
operating system from the `User-Agent` header and the User-Agent Client Hints that the user's browser sends.
The user's device writes these values, and anyone can change them with a browser setting, an extension or a
script. They are useful as hygiene signals, for example to steer users away from outdated browsers, but they
do not prove that the device is managed, patched, encrypted or free of malware.

- ZeroRay has no device posture check today: there is no agent on the device and no attestation of its state.
  Device posture is a recorded feature request (issue #53), not part of the current release.
- The admin UI shows this warning next to every browser and operating system rule.
- Do not use these rules as the only condition for sensitive applications. Combine them with identity,
  group, second factor (`mfa`), network (`ip_range`) or country rules, an approval workflow (ADR-0069) or an
  external webhook decision, and keep the applications themselves protected by their own login.

## 2. How long a grant stays usable

When the control plane allows a user to use an application, it issues an access grant (IF-5) for that
session and application; the data plane caches it and renews it about 60 seconds before it expires. A grant is
signed by the control plane and checked by the data plane and by the ray. Its lifetime is at most
**300 seconds** (`exp`; normally exactly 300, shorter when it depends on a temporary access grant that ends
earlier, ADR-0069), and the verifiers accept up to **30 seconds** of clock difference.

When the control plane is unreachable, a grant can be used past its expiry for up to its **degraded grace**
(`dgr`, ADR-0042), so that established sessions survive a short control plane outage (NFR-HA-02):

- The grace comes from the control plane setting `grant_degraded_grace` (Admin API
  `Settings.policy.grant_degraded_grace_seconds`, 0 to 300, default **300**), and is signed into each grant.
- An honest data plane uses the grace only while it cannot reach the control plane, and never beyond
  `degraded_mode_max`, 5 minutes after the grant's `exp` (fixed, not configurable). A ray uses the grace only
  while it has received no configuration newer than the grant's expiry.

The worst case therefore follows from a **compromised data plane** that also withholds configuration and
revocations from the ray: it can keep using a grant it already holds until `exp + dgr + 30 s`, at most
**10.5 minutes** after the grant was issued. Revoking the user or the session does not reach a ray that such a
data plane cuts off. An honest data plane that has lost the control plane keeps serving established sessions
until at most `exp + 5 min` (10 minutes after issue), and cannot pass on revocations it never receives. With an
honest data plane and a running control plane, a grant is not used past `exp`, a ray stops accepting its grace
within about 60 seconds of `exp`, and revocations reach the data planes and rays within 10 seconds
(FR-POL-07).

How to narrow it:

- Set `grant_degraded_grace` to **0**. The worst case drops to `exp + 30 s` (5.5 minutes after issue). The price
  is that during a control plane outage only already open streams survive: new requests, new connections and
  remote session reconnects fail once the last grant passes `exp + 30 s`, so control plane upgrades and
  restarts can interrupt users and NFR-HA-02 is no longer met (see the
  [upgrade guide](../operations/upgrade.md)).
- Keep clocks synchronised (NTP) on every host; the 30-second tolerance is the limit, not a target.
- The grant lifetime itself is not configurable.

## 3. The data plane sees the content of active sessions

The data plane terminates TLS for every published application and relays the remote desktop and shell
sessions (IF-7) between the browser and the ray. It therefore sees the content of active sessions in clear
text: HTTP requests and responses, including identity headers ZeroRay injects, form contents and downloads,
and the keystrokes, screen updates and clipboard of remote sessions. Session recordings are encrypted per
session before they leave the data plane (IF-10), but the data plane sees the stream it records.

ZeroRay limits what a compromised data plane gains (specification section 8.1): it holds no long-lived
secrets other than its own identity and its server TLS keys, cannot sign grants, cannot read the identity
provider secrets or the stored target credentials (sealed to the rays), and cannot reach applications for
which it has no live grant. It can, however, read and
change the traffic of the sessions that pass through it while it is compromised.

How to narrow it:

- Run the data plane in its own DMZ cluster, separate from the management cluster (the production topology in
  the [installation guide](../operations/install.md)); the single-server install is for evaluation.
- Keep end-to-end protection on the application side where it matters: applications that encrypt or sign
  their own content (for example signed documents) stay protected beyond the data plane.
- Monitor the data plane hosts as internet-facing systems. If a replica is suspected compromised, revoke it
  (`POST /dataplanes/{id}:revoke`, ADR-0049) and renew the server certificates whose keys it held (see the
  [certificates guide](../operations/certificates.md)).

## 4. SoftHSM2 is a software token, not a hardware HSM

The control plane keeps the master key, the built-in component CA key and the grant signing keys in a
PKCS#11 token. The default token is SoftHSM2, which runs inside the control plane process and stores the keys
in files on the control plane's volume, encrypted with the token PIN. The private ACME CA keeps its root and
intermediate keys in its own SoftHSM2 token in the CA workload (ADR-0056), with the same limits.

- Anyone who can read the control plane's memory, or both its token volume and its PIN, can use or extract the
  keys. A hardware HSM keeps the keys in separate hardware and does not release them.
- Key values can also remain in saved CPU registers in process memory after a signing call; the control plane
  disables core dumps and ptrace access, and the residue is accepted (ADR-0071).
- The token sits on a ReadWriteOnce volume, which limits the control plane to one replica: each restart is a
  short outage for new logins. Two or more replicas need the network HSM mode (ADR-0082,
  [install.md](../operations/install.md#highly-available-control-plane-network-hsm-mode)).

How to narrow it:

- Use a hardware HSM or a network HSM through its PKCS#11 module for production, for the control plane
  (chart values `controlplane.pkcs11.initSoftHSM=false`, `modulePath` and `moduleVolume`, which also allow
  several replicas) and for the private ACME CA (chart value `acmeCA.pkcs11.modulePath`). Both use only standard PKCS#11 mechanisms
  (ADR-0006, ADR-0014, ADR-0056); the module is mounted and selected by the operator.
- Keep the token PIN in a Kubernetes secret readable only by the control plane, encrypt the volume and its
  backups, and restrict who can open a shell in the control plane pod.

## 5. Related limits

- **Audit checkpoints need an external copy.** The signed checkpoints of the audit chain prove tampering only
  when compared with a copy outside the deployment, such as the SIEM ([SIEM guide](../operations/siem.md),
  issue #279).
- **A compromised control plane is a full compromise.** It holds the identity provider secrets, the signing
  keys and the target credentials (specification section 8.1); isolate it on the management network.
- **Replay from the same device context.** A stolen session cookie replayed from the same client address and
  user agent is not distinguishable from the victim until the idle timeout or the session lifetime ends
  ([threat model, section 5](threat-model.md#5-residual-risks-accepted-by-design)).
