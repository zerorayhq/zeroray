# Support and version policy

ZeroRay is developed and maintained by 500 miles s.r.o. This page describes which versions receive fixes and
what support is available. Prices are on [zeroray.io](https://zeroray.io/) and are provisional until 1.0.

## Versions

ZeroRay uses semantic versioning: `MAJOR.MINOR.PATCH`. Patch releases contain fixes only. Minor releases add
features and keep the management API compatible within a major version (the API v1 policy is being written
for 1.0, see #258). Upgrades are supported from the previous minor version.

From 1.0, selected minor releases are designated LTS (long-term support) in their release notes.

## Support tiers

| Tier | Versions that receive fixes | Response |
|---|---|---|
| Community (free) | The latest release only. | Best effort through GitHub issues and discussions. |
| Paid support | Security and critical fixes for the current and the previous minor version, so about 12 months per minor version. | Within 1 business day; critical issues within 4 business hours. |
| Enterprise | As paid support, plus LTS releases supported for 24 months. | As paid support. |

Business hours are Monday to Friday, 9:00 to 17:00 Central European Time, excluding Czech public holidays.

A **critical issue** is a security vulnerability rated high or critical, or a fault that stops users from
reaching their applications in a production installation, with no workaround.

## End of life

A version reaches end of life when it leaves the supported window of every tier above. It then receives no
fixes, including security fixes. End-of-life dates for LTS releases are stated in their release notes.

## Security reports

Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md). Security fixes are released
for every version that is supported under the tiers above and published as GitHub security advisories.
