#!/bin/bash
# The shared Mac jetsams a new build (exit 137) when the previous job has not
# released its memory yet. One pause and retry is enough for that.
set -u
"$@"
code=$?
if [ "$code" -eq 137 ]; then
  echo "process was killed, retrying once"
  sleep 20
  "$@"
  code=$?
fi
exit "$code"
