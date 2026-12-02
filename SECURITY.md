# Security policy

ZeroRay is an access gateway, so security reports get priority over everything else.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through GitHub:
[Report a vulnerability](https://github.com/zerorayhq/zeroray/security/advisories/new) (the "Security" tab of
this repository, "Report a vulnerability").

Include what you found, the affected version or commit, how to reproduce it, and what an attacker gains. A
proof of concept helps but is not required.

What to expect:

- an acknowledgement within 3 working days,
- an assessment and a plan within 14 days,
- a fix and a published advisory, crediting you if you wish, coordinated with you before disclosure.

ZeroRay is maintained by one person in their spare time, so these are targets, not guarantees.

## Supported versions

Only the latest release receives security fixes until version 1.0.

## Scope

In scope: the control plane, data plane, ray, portal, admin UI, the Helm chart and the single-node installer
in this repository. Out of scope: third-party components used unmodified (report those upstream), the test
fixtures under `test/` and `deploy/targets/`, and the demo credentials of the bundled Keycloak test realm,
which are meant for evaluation only.

## Hardening notes

- The single-node installation is for demos and evaluations; use the separate management and DMZ clusters of
  [docs/operations/install.md](docs/operations/install.md) in production.
- The threat model is in [docs/security/threat-model.md](docs/security/threat-model.md).
