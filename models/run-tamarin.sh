#!/usr/bin/env bash
# Proves every lemma of 1 Tamarin theory in the tlmaccess-tamarin image and prints the
# summary. Usage: models/run-tamarin.sh <theory.spthy> [seconds] [-D=FLAG ...]
# Set LEMMA to prove 1 lemma only. The full log goes to $LOGDIR (default ~/.cache/tlmaccess-models).
set -euo pipefail

model="${1:?usage: run-tamarin.sh <theory.spthy> [seconds] [-D=FLAG ...]}"
secs="${2:-1800}"
shift 2 || shift $#
dir="$(cd "$(dirname "$model")" && pwd)"
name="$(basename "$model")"
logdir="${LOGDIR:-$HOME/.cache/tlmaccess-models}"
mkdir -p "$logdir"
tag="${name%.spthy}"
for flag in "$@"; do
  tag="${tag}_${flag#-D=}"
done
log="$logdir/$tag${LEMMA:+_$LEMMA}.log"

start=$(date +%s)
status=0
docker run --rm --network none --cap-drop ALL -e LANG=C.UTF-8 --memory 8g --memory-swap 8g --cpus 4 -v "$dir:/m:ro" tlmaccess-tamarin \
  timeout "$secs" tamarin-prover "--prove${LEMMA:+=$LEMMA}" "$@" "/m/$name" >"$log" 2>&1 || status=$?
echo "== $tag (exit $status, $(( $(date +%s) - start )) s, log $log)"
sed -n '/summary of summaries/,$p' "$log" | grep -E '\(.*steps\)|verified|falsified|analysis incomplete|WARNING' || tail -5 "$log"
