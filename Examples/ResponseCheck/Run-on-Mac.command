#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
if [[ "$(uname -s)" != Darwin ]]; then
    echo 'The simulator requires a Mac with Xcode. Use bash checks/portable.sh for the portable checks.'
    exit 1
fi
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset PYTHONOPTIMIZE PYTHONPATH PYTHONHOME
xcodebuild -version
xcrun --find simctl >/dev/null
echo 'Step 1 of 3   Testing the classifier and synthetic server'
bash checks/portable.sh
echo 'Step 2 of 3   Selecting an installed iPhone simulator'
device="$(xcrun simctl list devices available -j | python3 -c '
import json,sys,re
choices=[]
for runtime,devices in json.load(sys.stdin)["devices"].items():
    if ".iOS-" not in runtime:
        continue
    version=tuple(map(int,re.findall(r"[0-9]+",runtime.split(".iOS-")[-1])))
    for d in devices:
        if d.get("isAvailable", True) and d["name"].startswith("iPhone") and version >= (18,):
            choices.append((d["state"]=="Booted",version,d["udid"]))
if not choices:
    sys.exit("Install an iPhone simulator with iOS 18 or later in Xcode Settings.")
print(max(choices)[2])')"
work="$(mktemp -d "${TMPDIR:-/tmp}/ResponseCheck.XXXXXXXX")"
server=""
cleanup() {
    if [[ -n "$server" ]]; then
        kill "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
mkdir "$work/Package"
cp -R Sources Tests Package.swift "$work/Package/"
python3 -B checks/routes.py "$work/port" "$work/verified" &
server=$!
for ((i=0; i<100; i++)); do
    if [[ -s "$work/port" ]]; then break; fi
    sleep 0.1
done
if [[ ! -s "$work/port" ]]; then echo 'Could not start the local test server.'; exit 1; fi
port="$(cat "$work/port")"
[[ "$port" =~ ^[0-9]+$ ]] || exit 1
cd "$work/Package"
printf 'let fixturePort = %s\n' "$port" > Tests/PageProbeTests/Port.swift
xcodebuild -list -json > "$work/list.json"
scheme="$(python3 - "$work/list.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
schemes = [s for v in data.values() if isinstance(v, dict) for s in v.get("schemes", [])]
for s in ("PageProbe-Package", "PageProbe"):
    if s in schemes:
        print(s)
        break
else:
    sys.exit("Could not find the PageProbe test scheme.")
PY
)"
echo 'Step 3 of 3   Running WebKit in the simulator. The first run may take several minutes.'
ret=0
xcodebuild test -scheme "$scheme" -destination "platform=iOS Simulator,id=$device" \
    -parallel-testing-enabled NO -derivedDataPath "$work/Build" > "$work/build.log" 2>&1 || ret=$?
echo '--- ResponseCheck summary ---'
grep -Eo 'CHECK (status-|trial |keep |drop |preserve |loop |WebKit )[a-zA-Z0-9 =_-]+' "$work/build.log" || true
if [[ $ret != 0 ]]; then
    echo 'INCOMPLETE   Xcode reported a build or test failure.'
    echo 'Check the lines below locally. Redact file paths before sharing.'
    grep -Ei 'error:|failed:|failed \(|test failed|harnessDeadline|timed out|loadRejected' "$work/build.log" | tail -12 || true
    exit 2
fi
if [[ ! -s "$work/verified" ]] || ! grep -q 'CHECK trial suite finished' "$work/build.log"; then
    echo 'INCOMPLETE   Did not verify all six final responses and their sources.'
    exit 3
fi
if ! grep -q 'CHECK WebKit fixture finished' "$work/build.log" || ! grep -q 'TEST SUCCEEDED' "$work/build.log"; then
    echo 'INCOMPLETE   Could not confirm the WebKit run from the test output.'
    exit 3
fi
echo 'PASS   ResponseCheck simulator and loopback checks passed. StealthOS and Tor were not run.'
