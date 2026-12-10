# Security policy

ZeroRay is an access gateway, so security reports get priority over everything else.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately, either through GitHub:
[Report a vulnerability](https://github.com/zerorayhq/zeroray/security/advisories/new) (the "Security" tab of
this repository, "Report a vulnerability"), or by email to
[security@zeroray.io](mailto:security@zeroray.io).

Include what you found, the affected version or commit, how to reproduce it, and what an attacker gains. A
proof of concept helps but is not required.

What to expect:

- an acknowledgement within 3 business days,
- an assessment and a plan within 14 days,
- a fix and a published advisory, crediting you if you wish, coordinated with you before disclosure.

ZeroRay is developed and maintained by 500 miles s.r.o. These are our targets for every report. Customers with
a support contract get the response times of their contract (see [docs/SUPPORT.md](docs/SUPPORT.md)).

## Supported versions

Security fixes follow the [support policy](docs/SUPPORT.md):

| Version | Security fixes |
|---|---|
| Latest release | Yes, for everyone. |
| Previous minor version | For customers with paid support, about 12 months per minor version. |
| LTS releases (from 1.0) | For Enterprise customers, 24 months. |
| Older versions | No. |

Before 1.0 there is no LTS release, and only the latest release and, for paid support, the previous minor
version receive fixes.

## Scope

In scope: the control plane, data plane, ray, portal, admin UI, the Helm chart and the single-node installer
in this repository. Out of scope: third-party components used unmodified (report those upstream), the test
fixtures under `test/` and `deploy/targets/`, and the demo credentials of the bundled Keycloak test realm,
which are meant for evaluation only.

## Hardening notes

- The single-node installation is for demos and evaluations; use the separate management and DMZ clusters of
  [docs/operations/install.md](docs/operations/install.md) in production.
- The threat model is in [docs/security/threat-model.md](docs/security/threat-model.md).
