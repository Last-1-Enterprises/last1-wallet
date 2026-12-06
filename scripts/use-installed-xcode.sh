#!/bin/bash
# Point this job at an Xcode that is already installed. Does not change xcode-select.
set -euo pipefail

if xcodebuild -version >/dev/null 2>&1; then
  xcodebuild -version
  exit 0
fi

developer=""
for app in /Applications/Xcode*.app; do
  candidate="${app}/Contents/Developer"
  if [[ -x "${candidate}/usr/bin/xcodebuild" ]]; then
    developer="${candidate}"
  fi
done

if [[ -z "${developer}" ]]; then
  echo "No Xcode installation found" >&2
  exit 1
fi

echo "DEVELOPER_DIR=${developer}" >> "${GITHUB_ENV}"
echo "Using ${developer}"
DEVELOPER_DIR="${developer}" xcodebuild -version
