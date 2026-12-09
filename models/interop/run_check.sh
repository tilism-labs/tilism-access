#!/bin/bash
# Usage: run_check.sh build | inputs | a | b | c
#   build   preparse the reference's sage files into build/sagelib (needs the clone in ref/ and its 2 submodules)
#   inputs  write io/a.json, io/b.json and io/c.json (c is fresh random values: run it again for another run)
#   a|b|c   run the Go test and the reference on io/<x>.json and compare byte for byte; b and c also cross-verify
set -eu
# W holds ref/ (the reference clone), build/, io/, driver/ (these files) and access/ (a copy
# of this repo with internal/cpace/interop_test.go).
W="${INTEROP_DIR:-$HOME/.cache/tlmaccess-models/interop}"
IMG=sagemath/sagemath:latest

sagerun() { # the reference runs only here: no network, no capabilities, ref and driver read-only
  docker run --rm --network none --entrypoint "" --cap-drop ALL --security-opt no-new-privileges \
    --memory 3g --cpus 2 --user 1001:1001 -e HOME=/build -e DOT_SAGE=/build/.sage \
    -v "$W/ref:/ref:ro" -v "$W/build:/build" -v "$W/driver:/driver:ro" -v "$W/io:/io" "$IMG" "$@"
}
refrun() { sagerun sage -python -I /driver/ref_driver.py "$@"; }
gorun() { # INTEROP_PEER is optional, passed through when set
  (cd "$W/access" && GOPROXY=off go test ./internal/cpace/ -run TestInteropWithTheReference -count=1) >/dev/null
}

case "$1" in
build) sagerun bash /driver/build_ref.sh ;;
inputs) python3 -I "$W/driver/make_inputs.py" "$W/io" "$W/access/testvectors/hostjoin" ;;
a | b | c)
  x="$1"
  refrun /io/$x.json /io/$x.ref.json
  INTEROP_IN="$W/io/$x.json" INTEROP_OUT="$W/io/$x.go.json" gorun
  if [ "$x" = a ]; then
    python3 -I "$W/driver/compare.py" "check $x" "$W/io/$x.json" "$W/io/$x.go.json" "$W/io/$x.ref.json"
  else
    refrun /io/$x.json /io/$x.ref2.json /io/$x.go.json
    INTEROP_IN="$W/io/$x.json" INTEROP_OUT="$W/io/$x.go2.json" INTEROP_PEER="$W/io/$x.ref.json" gorun
    python3 -I "$W/driver/compare.py" "check $x" "$W/io/$x.json" "$W/io/$x.go.json" "$W/io/$x.ref.json" \
      "$W/io/$x.go2.json" "$W/io/$x.ref2.json"
  fi
  ;;
esac
