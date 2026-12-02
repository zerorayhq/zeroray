#!/usr/bin/env bash
# Removes the ray and the sample web target started by e2e-ray.sh
# (a separate file so that ZERORAY_E2E_RAY_STOP_CMD needs no
# arguments).
exec "$(dirname "${BASH_SOURCE[0]}")/e2e-ray.sh" stop
