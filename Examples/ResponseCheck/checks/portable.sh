#!/bin/bash
set -euo pipefail
unset PYTHONOPTIMIZE PYTHONPATH PYTHONHOME
umask 077
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
args=(-std=c11 -Wall -Wextra -Werror -pedantic -ISources/ProbeCore/include Sources/ProbeCore/ProbeCore.c Sources/ProbeCore/Trace.c)
cc "${args[@]}" checks/core.c -o "$work/core"
"$work/core"
python3 -B checks/test_local.py
if [[ "$(uname -s)" == Darwin ]]; then
    cc "${args[@]}" -dynamiclib -o "$work/core.dylib"
else
    cc "${args[@]}" -fPIC -shared -o "$work/core.dylib"
fi
python3 -B checks/redirects.py "$work/core.dylib"
cc "${args[@]}" checks/evidence.c -o "$work/evidence"
"$work/evidence"
python3 -B checks/test_routes.py "$work/core.dylib"
