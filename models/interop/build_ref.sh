#!/bin/bash
# Runs INSIDE the sage container. /ref is the cfrg clone (read-only), /build is writable scratch.
# Preparses the 4 .sage files the ristretto255 suite needs, the way poc/Makefile does, into /build/sagelib.
set -eu
cd /build
mkdir -p sagelib src
V=/ref/poc/draft-irtf-cfrg-voprf/poc
cp /ref/poc/CPace_string_utils.sage /ref/poc/CPace_hashing.sage /ref/poc/CPace_coffee.sage "$V/ristretto_decaf.sage" src/
cp "$V/h2c/poc/hash_to_field.py" sagelib/hash_to_field.py
echo pass > sagelib/__init__.py
for f in CPace_string_utils CPace_hashing CPace_coffee ristretto_decaf; do
  sage --preparse "src/$f.sage"
  mv "src/$f.sage.py" "sagelib/$f.py"
done
ls sagelib
