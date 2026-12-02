# Sample targets

The four sample targets of the development environment (issue #10) and, later, of the integration and
end-to-end tests. `test/fixtures/dev/dev.sh` starts them from pinned public images; there is nothing to build.

| Target | Protocol | Image | Login |
| --- | --- | --- | --- |
| Web application | HTTP | `traefik/whoami:v1.12.0` | none; echoes the request including headers, so tests can assert the identity headers the data plane injects |
| SSH server | SSH | `linuxserver/openssh-server:10.3_p1-r2-ls244` | user `zeroray`, password `TARGET_PASSWORD` |
| RDP server | RDP (xrdp) | `linuxserver/rdesktop:alpine-icewm-073a0b29-ls146` | user `abc`, password `TARGET_PASSWORD` (set at startup) |
| VNC server | VNC | `jlesage/filezilla:v26.11.1` | password `TARGET_PASSWORD` |

`TARGET_PASSWORD` is generated into `bin/dev/credentials.env` and is development-only. The images are test
fixtures, not part of any ZeroRay deliverable; WS12 and WS13 may replace them with their own builds for the
end-to-end environment.
