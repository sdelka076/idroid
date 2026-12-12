#!/bin/sh
# The identifier of what gpu/prebuilt/ was built from, on one line.
#
# gpu-host.cpp, the script that builds it, the pinned upstream commits in env.sh, and the
# patches they are built with. Any of those changing makes a prebuilt stale; nothing else
# can, because gpu/host/gpu-host.cpp includes no header from this tree and the library comes
# from the commits gpu/env.sh pins.
#
# Both the job that decides whether to rebuild and the job that rebuilds print this, so the
# two cannot disagree about what "current" means.
set -eu
cd "$(dirname "$0")/.."
inputs="$(sha256sum gpu/host/gpu-host.cpp gpu/env.sh scripts/build-gpu.sh \
          | sha256sum | cut -d' ' -f1)"
patches="$(git rev-parse HEAD:gpu/patches 2>/dev/null || echo none)"
printf '%s %s\n' "$inputs" "$patches"
