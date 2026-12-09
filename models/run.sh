#!/usr/bin/env bash
# Runs 1 ProVerif model in the tlmaccess-proverif image and prints its RESULT lines.
# Usage: models/run.sh <model.pv> [library-name] [seconds]
# The full log goes to $LOGDIR (default ~/.cache/tlmaccess-models), 1 file per model.
set -euo pipefail

model="${1:?usage: run.sh <model.pv> [library] [seconds]}"
lib="${2:-}"
secs="${3:-900}"
dir="$(cd "$(dirname "$model")" && pwd)"
name="$(basename "$model")"
logdir="${LOGDIR:-$HOME/.cache/tlmaccess-models}"
mkdir -p "$logdir"
log="$logdir/${name%.pv}.log"

args=()
if [[ -n "$lib" ]]; then
  args+=(-lib "/m/$lib")
fi

start=$(date +%s)
status=0
docker run --rm --network none --cap-drop ALL --memory 8g --memory-swap 8g --cpus 4 -v "$dir:/m:ro" tlmaccess-proverif \
  timeout "$secs" proverif "${args[@]}" "/m/$name" >"$log" 2>&1 || status=$?
echo "== $name (exit $status, $(( $(date +%s) - start )) s, log $log)"
grep -E '^RESULT|Error' "$log" || true
