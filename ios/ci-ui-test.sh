#!/bin/bash
# One booted simulator. Unit tests and UI tests are separate xcodebuild processes.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
sim() { bash "$ROOT/scripts/ci-simulator.sh" "$@"; }
UDID=""
OWNED=0

screenshot_dir() {
  printf '%s/last1-ui-screenshots' "${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
}

copy_ui_screenshots() {
  local out
  out="$(screenshot_dir)"
  mkdir -p "$out"
  if [[ -z "${UDID}" ]]; then
    echo "No simulator UDID, so UI screenshots were not copied." >&2
    return 0
  fi
  local container id
  for id in app.last1.wallet.placeholder.uitests app.last1.wallet.placeholder.uitests.xctrunner; do
    container="$(xcrun simctl get_app_container "$UDID" "$id" data 2>/dev/null || true)"
    if [[ -n "$container" && -d "$container/Documents/screenshots" ]]; then
      cp -f "$container/Documents/screenshots/"*.png "$out"/ 2>/dev/null || true
    fi
  done
  local root="$HOME/Library/Developer/CoreSimulator/Devices/${UDID}/data/Containers"
  if [[ -d "$root" ]]; then
    local dir
    while IFS= read -r dir; do
      cp -f "$dir"/*.png "$out"/ 2>/dev/null || true
    done < <(find "$root" -type d -name screenshots -path '*/Documents/screenshots' 2>/dev/null || true)
  fi
  echo "UI screenshots in ${out}:"
  ls -la "$out" || true
}

require_ui_screenshots() {
  local out missing=0 name
  out="$(screenshot_dir)"
  local expected=(
    welcome-light.png
    welcome-dark.png
    recovery-phrase-light.png
    recovery-phrase-dark.png
    credentials-empty-light.png
    credentials-empty-dark.png
    settings-security-light.png
    settings-security-dark.png
    verify-light.png
    verify-dark.png
    backup-banner-light.png
    verify-expired-light.png
  )
  for name in "${expected[@]}"; do
    if [[ ! -s "$out/$name" ]]; then
      echo "missing screenshot: $name" >&2
      missing=1
    fi
  done
  return "$missing"
}

cleanup() {
  status=$?
  copy_ui_screenshots || true
  if [[ "$status" -eq 0 ]]; then
    require_ui_screenshots || status=$?
  fi
  sim release "$UDID" "$OWNED" || true
  exit "$status"
}
trap cleanup EXIT

jobs="$(bash "${ROOT}/scripts/xcode-job-count.sh" 2>/dev/null || true)"
case "$jobs" in
  ''|*[!0-9]*) jobs=2 ;;
esac
if [[ "$jobs" -lt 1 ]]; then
  jobs=1
fi

logdir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
if [[ -n "${RUNNER_TEMP:-}" ]]; then
  derived="${RUNNER_TEMP}/derived-last1-ios"
else
  derived="${TMPDIR:-/tmp}/derived-last1-ios"
fi
mkdir -p "$derived"

read -r UDID OWNED < <(sim prepare)

echo "Building tests for simulator ${UDID} (${LAST1_SIMULATOR_NAME:-unpinned})"
xcrun simctl list devices | grep -F "${UDID}" || true
xcodebuild build-for-testing \
  -project "${ROOT}/ios/Last1Wallet/Last1Wallet.xcodeproj" \
  -scheme Last1Wallet \
  -destination "platform=iOS Simulator,id=${UDID}" \
  -derivedDataPath "$derived" \
  -jobs "$jobs" \
  -skipPackagePluginValidation \
  -skipMacroValidation \
  COMPILER_INDEX_STORE_ENABLE=NO \
  SWIFT_ENABLE_EXPLICIT_MODULES=NO \
  CODE_SIGNING_ALLOWED=YES \
  CODE_SIGN_IDENTITY=- \
  CODE_SIGNING_REQUIRED=NO \
  DEVELOPMENT_TEAM=

xctestrun=""
for candidate in "$derived/Build/Products"/*.xctestrun; do
  if [[ -f "$candidate" ]]; then
    xctestrun="$candidate"
    break
  fi
done
if [[ -z "$xctestrun" ]]; then
  echo "build-for-testing did not write an xctestrun under ${derived}" >&2
  exit 1
fi

test_args=(
  xcodebuild test-without-building
  -xctestrun "$xctestrun"
  -destination "platform=iOS Simulator,id=${UDID}"
  -derivedDataPath "$derived"
  -parallel-testing-enabled NO
  -maximum-concurrent-test-simulator-destinations 1
  CODE_SIGNING_ALLOWED=YES
  CODE_SIGN_IDENTITY=-
  CODE_SIGNING_REQUIRED=NO
  DEVELOPMENT_TEAM=
)

sim boot "$UDID"

set +e
sim run "${logdir}/last1-unit-test.log" -- "${test_args[@]}" -only-testing:Last1WalletTests
STATUS=$?
set -e
if [[ "$STATUS" -ne 0 ]]; then
  exit "$STATUS"
fi

ui_log="${logdir}/last1-ui-test.log"
set +e
sim run "$ui_log" -- "${test_args[@]}" -only-testing:Last1WalletUITests
STATUS=$?
set -e
if [[ "$STATUS" -ne 0 ]] && sim killed "$STATUS" "$ui_log"; then
  echo "UI tests were killed. Retrying once."
  sim settle
  sim boot "$UDID"
  set +e
  sim run "$ui_log" -- "${test_args[@]}" -only-testing:Last1WalletUITests
  STATUS=$?
  set -e
fi
if [[ "$STATUS" -ne 0 ]]; then
  exit "$STATUS"
fi
