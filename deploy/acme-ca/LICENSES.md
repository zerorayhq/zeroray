# Third-party components of the ZeroRay ACME CA image

This image (`zeroray/acme-ca`, ADR-0056) contains, besides the chart's init script
(`/usr/local/bin/zeroray-acme-ca-init`, part of ZeroRay under the GNU Affero General Public License v3.0,
source at https://github.com/zerorayhq/zeroray):

- the Smallstep step-ca HSM image `smallstep/step-ca:0.30.2-hsm` as its base (Debian 13), with these
  Go programs:

| Component | Version | Licence | Source |
| --- | --- | --- | --- |
| step-ca (github.com/smallstep/certificates) | 0.30.2 | Apache-2.0 | https://github.com/smallstep/certificates/archive/refs/tags/v0.30.2.tar.gz |
| step CLI (github.com/smallstep/cli) | 0.30.2 | Apache-2.0 | https://github.com/smallstep/cli/archive/refs/tags/v0.30.2.tar.gz |
| step-kms-plugin (github.com/smallstep/step-kms-plugin) | 0.16.2 | Apache-2.0 | https://github.com/smallstep/step-kms-plugin/archive/refs/tags/v0.16.2.tar.gz |

- the Debian packages of that base image and SoftHSM2 (`softhsm2`, BSD-2-Clause) from Debian trixie, among
  them GPL and LGPL packages. Each Debian package carries its copyright and licence in
  `/usr/share/doc/<package>/copyright`; the common licence texts, including Apache-2.0, are in
  `/usr/share/common-licenses/`.

Every package and Go module of the image, with version and licence, is listed in the SPDX SBOM attached to
the image in the registry and in `THIRD_PARTY_NOTICES.md` of the release (ADR-0048).

All components are used unmodified. ZeroRay images are published on the GitHub container registry. The
complete corresponding source of the GPL and LGPL components is published at the upstream locations listed
in the release notice (Debian packages: https://snapshot.debian.org), and for at least three years after
each release the maintainers provide a copy on request through the issue tracker of
https://github.com/zerorayhq/zeroray (written offer under GPL-2.0 section 3(b) and LGPL-2.1 section 6(c)).
Anyone who redistributes the image takes on the same obligation.
