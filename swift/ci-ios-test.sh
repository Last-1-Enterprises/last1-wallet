#!/bin/bash
# Package tests on one simulator. Compile while it is shut down.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
sim() { bash "$ROOT/scripts/ci-simulator.sh" "$@"; }
DEST="${ROOT}/swift/Last1WalletCore/Tests/Last1WalletCoreTests/Vectors"
rm -rf "${DEST}"
mkdir -p "${DEST}"
cp -R "${ROOT}/vectors/." "${DEST}/"
mkdir -p "${DEST}/status"
cp "${ROOT}/testdata/status/zlib-ts.json" "${DEST}/status/zlib-ts.json"
cd "${ROOT}/swift/Last1WalletCore/Host"

UDID=""
OWNED=0
cleanup() {
  status=$?
  sim release "$UDID" "$OWNED" || true
  exit "$status"
}
trap cleanup EXIT

read -r UDID OWNED < <(sim prepare)

if [[ -n "${RUNNER_TEMP:-}" ]]; then
  derived="${RUNNER_TEMP}/derived-last1-swift"
else
  derived="${TMPDIR:-/tmp}/derived-last1-swift"
fi
mkdir -p "$derived"

echo "Building Swift host tests for simulator ${UDID} (${LAST1_SIMULATOR_NAME:-unpinned})"
xcrun simctl list devices | grep -F "${UDID}" || true
build_log="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/last1-swift-sim-build.log"
build_cmd=(
  xcodebuild build-for-testing
  -project Last1WalletHost.xcodeproj
  -scheme Last1WalletHost
  -destination "platform=iOS Simulator,id=${UDID}"
  -derivedDataPath "$derived"
  -jobs 2
  -skipPackagePluginValidation
  -skipMacroValidation
  COMPILER_INDEX_STORE_ENABLE=NO
  SWIFT_ENABLE_EXPLICIT_MODULES=NO
  CODE_SIGNING_ALLOWED=YES
  CODE_SIGN_IDENTITY=-
  CODE_SIGNING_REQUIRED=NO
)
set +e
sim run "$build_log" -- "${build_cmd[@]}"
status=$?
set -e
if [[ "$status" -ne 0 ]] && sim killed "$status" "$build_log"; then
  echo "Swift host build was killed. Retrying once."
  sim settle
  set +e
  sim run "$build_log" -- "${build_cmd[@]}"
  status=$?
  set -e
fi
if [[ "$status" -ne 0 ]]; then
  exit "$status"
fi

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

sim boot "$UDID"

log="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/last1-swift-sim.log"
run_test() {
  sim run "$log" -- \
    xcodebuild test-without-building \
    -xctestrun "$xctestrun" \
    -destination "platform=iOS Simulator,id=${UDID}" \
    -derivedDataPath "$derived" \
    -parallel-testing-enabled NO \
    -maximum-concurrent-test-simulator-destinations 1 \
    CODE_SIGNING_ALLOWED=YES \
    CODE_SIGN_IDENTITY=- \
    CODE_SIGNING_REQUIRED=NO
}

set +e
run_test
status=$?
set -e
if [[ "$status" -ne 0 ]] && sim killed "$status" "$log"; then
  echo "Swift simulator tests were killed. Retrying once."
  sim settle
  sim boot "$UDID"
  set +e
  run_test
  status=$?
  set -e
fi
exit "$status"
