#!/bin/bash
# One disposable iOS simulator for the shared Mac. Call with bash.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

delete_disposables() {
  python3 - <<'PY' || true
import json, subprocess
try:
    raw = subprocess.check_output(["xcrun", "simctl", "list", "devices", "-j"], text=True)
except subprocess.CalledProcessError:
    raise SystemExit(0)
data = json.loads(raw)
for devices in data.get("devices", {}).values():
    for device in devices:
        name = device.get("name") or ""
        udid = device.get("udid")
        if udid and (name.startswith("last1-ci-") or name.startswith("Last1 CI")):
            subprocess.run(["xcrun", "simctl", "delete", udid], check=False)
PY
}

prepare() {
  xcrun simctl shutdown all || true
  delete_disposables
  local source_udid selection
  source_udid="$(python3 "${ROOT}/scripts/select-ios-simulator.py")"
  selection="$(python3 - "$source_udid" <<'PY'
import json, os, subprocess, sys
source = sys.argv[1]
data = json.loads(subprocess.check_output(["xcrun", "simctl", "list", "devices", "-j"], text=True))
found = None
runtime_id = None
for runtime, devices in data.get("devices", {}).items():
    for device in devices:
        if device.get("udid") == source:
            found = device
            runtime_id = runtime
            break
    if found:
        break
if not found:
    sys.exit("selected simulator {} is gone".format(source))
name = found.get("name") or ""
if name.startswith("Last1 CI") or name.startswith("last1-ci-"):
    print(source, 1)
    sys.exit(0)
device_type = found.get("deviceTypeIdentifier")
if not device_type or not runtime_id:
    print(source, 0)
    sys.exit(0)
run_id = os.environ.get("GITHUB_RUN_ID", "local")
job = os.environ.get("GITHUB_JOB", "job")
created = subprocess.check_output(
    ["xcrun", "simctl", "create", "last1-ci-{}-{}".format(job, run_id), device_type, runtime_id],
    text=True,
).strip()
if not created:
    sys.exit("simctl create returned an empty udid")
print(created, 1)
PY
)"
  echo "$selection"
}

boot() {
  local udid="$1"
  local attempt
  for attempt in 1 2 3 4 5 6; do
    if xcrun simctl erase "$udid"; then
      xcrun simctl boot "$udid"
      xcrun simctl bootstatus "$udid" -b
      return 0
    fi
    sleep 2
  done
  echo "could not erase simulator ${udid}" >&2
  return 1
}

release() {
  local udid="${1:-}"
  local owned="${2:-0}"
  if [[ -z "$udid" ]]; then
    return 0
  fi
  xcrun simctl shutdown "$udid" >/dev/null 2>&1 || true
  if [[ "$owned" == 1 ]]; then
    xcrun simctl delete "$udid" >/dev/null 2>&1 || true
  fi
}

settle() {
  killall -KILL Simulator >/dev/null 2>&1 || true
  killall -KILL xcodebuild >/dev/null 2>&1 || true
  xcrun simctl shutdown all || true
}

stop() {
  settle
  delete_disposables
}

run() {
  local log="$1"
  shift
  if [[ "${1:-}" == "--" ]]; then
    shift
  fi
  set +e
  set +o pipefail
  "$@" 2>&1 | tee "$log"
  status=${PIPESTATUS[0]}
  exit "$status"
}

killed() {
  local status="$1"
  local log="$2"
  if [[ "$status" -eq 137 ]]; then
    exit 0
  fi
  if [[ "$status" -ne 0 ]] && grep -F -q "Killed: 9" "$log"; then
    exit 0
  fi
  exit 1
}

cmd="${1:-}"
shift || true
case "$cmd" in
  prepare) prepare ;;
  boot) boot "$@" ;;
  release) release "$@" ;;
  settle) settle ;;
  stop) stop ;;
  run) run "$@" ;;
  killed) killed "$@" ;;
  *)
    echo "usage: ci-simulator.sh prepare|boot|release|settle|stop|run|killed" >&2
    exit 2
    ;;
esac
