#!/bin/bash
# Browser tests on the Linux runner. The Playwright image supplies the system
# libraries when the host does not have them. Real test failures stay failures.
set -u
log="$RUNNER_TEMP/playwright-host.log"
npx playwright install chromium webkit
set +e
npm run test:browsers >"$log" 2>&1
code=$?
set -e
cat "$log"
if [ "$code" -eq 0 ]; then
  exit 0
fi
if ! grep -q "Host system is missing dependencies" "$log"; then
  exit "$code"
fi
echo "Host browser libraries are missing. Running the same tests in the Playwright image."
pkill -f scripts/static-server.mjs || true
docker run --rm \
  -v "$GITHUB_WORKSPACE:/work" \
  -w /work \
  -e PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
  -e npm_config_cache=/tmp/npm-cache \
  mcr.microsoft.com/playwright:v1.64.1-noble \
  bash -lc "npm run test:browsers"
