# Third-party components of the ZeroRay ray image

This image (`zeroray/ray`) contains, besides the ZeroRay ray binary:

- Apache Guacamole server (guacd) and libtelnet, built from their source releases on Alpine Linux:

| Component | Version | Licence | Source |
| --- | --- | --- | --- |
| guacamole-server (guacd, libguac) | 1.6.0 | Apache-2.0 | https://archive.apache.org/dist/guacamole/1.6.0/source/guacamole-server-1.6.0.tar.gz |
| libtelnet | 0.23 | LicenseRef-public-domain | https://github.com/seanmiddleditch/libtelnet/releases/download/0.23/libtelnet-0.23.tar.gz |

- the Alpine Linux packages of the base image and of guacd's libraries, among them FreeRDP 2 (Apache-2.0),
  LibVNCServer (GPL-2.0-or-later), libssh2 (BSD-3-Clause), libwebsockets (MIT), Ghostscript (AGPL-3.0) and
  other GPL and LGPL packages (for example busybox). Every package with its version and licence is listed in
  the SPDX SBOM attached to each image in the registry and in `THIRD_PARTY_NOTICES.md` of the release
  (ADR-0048); the source of each Alpine package is published by the Alpine Linux project (aports).

The licence texts of guacamole-server, libtelnet, FreeRDP, LibVNCServer, libssh2 and libwebsockets are in
`/licenses/guacd/<component>/`;
the licence texts of ZeroRay (AGPL-3.0) and of the Go modules of the ray binary are in `/licenses/LICENSE`
and `/licenses/go/` (see `/licenses/README.md`).

All components are used unmodified. The image adds one ZeroRay library of its own,
`/opt/zeroray/lib/zeroray-hostkey-pref.so` (AGPL-3.0, source in `deploy/ray/hostkey-pref/`), which is
preloaded into guacd and sets a libssh2 preference through libssh2's public API (ADR-0050 decision 11). ZeroRay images are published on the GitHub container registry. The
complete corresponding source of the GPL and LGPL components is published at the upstream locations listed
above and in the release notice, and for at least three years after each release the maintainers provide a
copy on request through the issue tracker of https://github.com/zerorayhq/zeroray (written offer under
GPL-2.0 section 3(b) and LGPL-2.1 section 6(c)). Anyone who redistributes the image takes on the same
obligation.
