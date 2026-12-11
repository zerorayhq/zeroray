# ADR-0082: Control plane high availability and the key store

- **Status:** accepted (owner decision 2026-12-11, option 1, recorded on issue #278)
- **Date:** 2026-12-11
- **Workstream:** WS1 with WS11 and WS12
- **Issue:** #278 (external agent review of a38cfb2), related #248 (HA multi-node), #259 (upgrade under load)

## Context

Section 5.1 of the specification says the control plane runs as two replicas that both serve requests.
Singleton jobs already use PostgreSQL advisory locks (`internal/controlplane/core/jobs`), so the service itself
is ready for more than one replica. The key store is not ready:

- The PKCS#11 token holds the master key, which wraps every data key in the database (ADR-0006, ADR-0025). It
  also holds the internal CA key and the grant and checkpoint signer keys (ADR-0014). The keys are used on the
  hot path: every grant is signed, and sealed values are unwrapped on use.
- The chart's token is SoftHSM2 on a ReadWriteOnce volume. The chart refuses `controlplane.replicas` above 1
  while `controlplane.pkcs11.enabled` is set, and uses the `Recreate` strategy.
- So every control plane restart is a short outage. Established sessions keep working on cached grants and the
  degraded grace (section 6.5). New logins and first decisions fail closed until the new pod is ready
  (docs/operations/upgrade.md, docs/security/trust-model.md).

SoftHSM2 is a file-backed software token. Two processes on different nodes must not share its files: file locks
over network storage are not reliable, and its objects are not designed for concurrent writers.

## Options

1. **Network HSM mode.** The control plane loads the PKCS#11 module of an HSM reachable over the network, such as
   a hardware HSM appliance or a cloud HSM with a PKCS#11 client. The chart then mounts no token volume, uses a
   `RollingUpdate` strategy and allows two or more replicas. All replicas use the same keys in the HSM, and the
   HSM provides the keys' availability. SoftHSM2 installs stay at one replica, with the limit documented.
   - Work: a chart mode without the token volume and SoftHSM init (the private ACME CA already has
     `initSoftHSM: false` and `moduleVolume`), an anti-affinity and PodDisruptionBudget for the control plane, a
     check that concurrent first starts create the master key only once, and a CI job with two replicas. The CI
     job can put a PKCS#11 network proxy in front of a SoftHSM2 token to stand in for an HSM.
   - It meets section 5.14 ("no key outside the token") without compromise, and it is what operators with a
     certification goal need anyway.
2. **Key service.** A new singleton component owns the SoftHSM2 token. Control plane replicas call it over mTLS
   for sign, wrap and unwrap.
   - Control plane replicas become stateless, but the key service is a single point of failure on the hot path,
     so the availability of new logins does not improve over today's single control plane.
   - It adds a new component, a new protocol and a new trust boundary.
3. **Token copy per replica.** Each replica gets its own copy of the token; keys are created extractable only
   under a key-encryption key and replicated by wrapping. Key rotation needs a coordinated write path.
   - This weakens "no key outside the token" (the key material leaves the token wrapped) and makes rotation and
     backup much harder. Not recommended.
4. **Stay at one replica for 1.0.** No work; the limit stays documented, and HA moves to a later release.

## Recommendation

Option 1 for 1.0: HA for installations with a network HSM, and one replica with SoftHSM2. It is the smallest
change that gives a real HA control plane, it keeps the key model intact, and the restart outage with SoftHSM2
stays documented together with how the degraded grace covers established sessions.

## Decision

Option 1, decided by the owner on 2026-12-11. A highly available control plane needs a network HSM: with a
network PKCS#11 module the chart runs two or more replicas with a `RollingUpdate` strategy, an anti-affinity and
a PodDisruptionBudget, and mounts no token volume. Installations with the SoftHSM2 token stay at one replica with
`Recreate`; the chart keeps refusing more, and the restart outage stays documented in
docs/operations/install.md, docs/operations/upgrade.md and docs/security/trust-model.md. The implementation is
tracked on issue #278 and follows this ADR.

## Consequences

- With option 1, the nightly upgrade job (#259) gets a variant with two control plane replicas behind the
  stand-in network HSM, where new logins must not fail during the upgrade either.
- Option 1 makes an HSM a prerequisite of a highly available control plane; the commercial terms should say so.
