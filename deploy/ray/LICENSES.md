# Third-party components of the ZeroRay ray image

This image (`zeroray/ray`) contains, besides the ZeroRay ray binary:

- the Apache Guacamole server image `guacamole/guacd:1.6.0` as its base (Apache License 2.0), with the
  components it builds from source:

| Component | Version | Licence | Source |
| --- | --- | --- | --- |
| guacamole-server (guacd, libguac) | 1.6.0 | Apache-2.0 | https://archive.apache.org/dist/guacamole/1.6.0/source/guacamole-server-1.6.0.tar.gz |
| FreeRDP (libfreerdp2, libwinpr2) | 2.11.7 | Apache-2.0 | https://github.com/FreeRDP/FreeRDP/archive/refs/tags/2.11.7.tar.gz |
| LibVNCServer (libvncclient, libvncserver) | 0.9.15 | GPL-2.0-or-later | https://github.com/LibVNC/libvncserver/archive/refs/tags/LibVNCServer-0.9.15.tar.gz |
| libssh2 | 1.11.1_DEV | BSD-3-Clause | https://github.com/libssh2/libssh2 (development snapshot of 1.11.1 as built by the guacd image) |
| libtelnet | 0.23 | LicenseRef-public-domain | https://github.com/seanmiddleditch/libtelnet/archive/refs/tags/0.23.tar.gz |
| libwebsockets | 4.3.5 | MIT | https://github.com/warmcat/libwebsockets/archive/refs/tags/v4.3.5.tar.gz |

- the Alpine Linux packages of that base image, among them GPL and LGPL packages (for example busybox).
  Every package with its version and licence is listed in the SPDX SBOM attached to
  each image in the registry and in `THIRD_PARTY_NOTICES.md` of the release (ADR-0048).

The licence texts of the components in the table are in `/licenses/guacd/<component>/` (libssh2's in `/opt/guacamole/share/doc/libssh2/`);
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
