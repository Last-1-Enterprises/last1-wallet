#!/bin/bash
# Cap compile tasks at 2. A wider build is what the shared Mac jetsams.
cores="$(sysctl -n hw.ncpu 2>/dev/null || echo 2)"
case "$cores" in
  ''|*[!0-9]*) cores=2 ;;
esac
if [ "$cores" -gt 2 ]; then
  echo 2
elif [ "$cores" -lt 1 ]; then
  echo 1
else
  echo "$cores"
fi
