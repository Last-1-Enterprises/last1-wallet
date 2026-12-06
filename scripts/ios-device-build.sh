#!/bin/bash
# Unsigned device build. Debug and Release are separate invocations.
set -u
configuration="$1"
derived="$2"
root="$(cd "$(dirname "$0")/.." && pwd)"
jobs="$(bash "$root/scripts/xcode-job-count.sh" 2>/dev/null || true)"
case "$jobs" in
  ''|*[!0-9]*) jobs=2 ;;
esac
if [ "$jobs" -lt 1 ]; then
  jobs=1
fi
xcodebuild build \
  -project ios/Last1Wallet/Last1Wallet.xcodeproj \
  -scheme Last1Wallet \
  -destination 'generic/platform=iOS' \
  -configuration "$configuration" \
  -derivedDataPath "$derived" \
  -jobs "$jobs" \
  -skipPackagePluginValidation \
  -skipMacroValidation \
  COMPILER_INDEX_STORE_ENABLE=NO \
  SWIFT_ENABLE_EXPLICIT_MODULES=NO \
  CODE_SIGNING_ALLOWED=NO \
  DEVELOPMENT_TEAM=
