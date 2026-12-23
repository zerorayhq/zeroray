# Support and version policy

ZeroRay is developed and maintained by 500 miles s.r.o. This page describes which versions receive fixes and
what support is available. Prices on [zeroray.io](https://zeroray.io/) are provisional.

## Versions

ZeroRay uses semantic versioning: `MAJOR.MINOR.PATCH`. Patch releases contain fixes only. Before 1.0, minor
releases may contain breaking changes. From 1.0, the Admin API (`/api/admin/v1`) has no breaking changes within
the major version, unless fixing a vulnerability needs one; the rules and the checks that enforce them are in
[ADR-0083](adr/0083-admin-api-v1-compatibility-policy.md) (proposed). Upgrades are tested from the previous release.

From 1.0, selected minor releases are designated LTS (long-term support) in their release notes.

## Support tiers

| Tier | Versions that receive fixes | Response target |
|---|---|---|
| Community (free) | The latest release only. | Best effort through GitHub issues and discussions. |
| Paid support | Security and critical fixes for the current and the previous minor version, so about 12 months per minor version. | Within 1 business day; critical issues within 4 business hours. |
| Enterprise | As paid support, plus LTS releases supported for 24 months. | As paid support. |

Business hours are Central European Time (CET/CEST) as defined in the support contract, which governs.

A **critical issue** is a security vulnerability with a CVSS score of 7.0 or higher, or a fault that stops users from
reaching their applications in a production installation, with no workaround.

## End of life

A version reaches end of life when it leaves the supported window of every tier above. It then receives no
fixes, including security fixes. End-of-life dates for LTS releases are stated in their release notes.

## Security reports

Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md). Security fixes are released
for every version that is supported under the tiers above and published as GitHub security advisories.
