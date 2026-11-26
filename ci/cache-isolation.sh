#!/usr/bin/env bash
# Fails if a volume that a service running project code can write is mounted by a service with a network or a
# writable tree, or if a volume that every checkout shares is writable by a service running project code.
# `make cache-isolation` runs it on the host, against compose's resolved config for $PROJECT.
#
# build, e2e-build, root and swift run project code (tests, dependency build scripts, generators, the PR's own
# binaries). write, get and download have a writable tree or a network. Every cache in a volume trusts what it reads:
# the go tool and cargo trust extracted module and crate sources, and Go's build cache (with its module index),
# golangci-lint's cache and cargo's target directory trust their entries. So a volume that one of the first 4 mounts
# read-write must not be mounted at all by the other 3, under any path. The check reads compose's own resolved config,
# so it covers every volume and mount path, including ones added later, and it fails on a service in neither list, so
# a new service has to be put in one.
#
# The module cache and the crate registry are external volumes that all of a user's checkouts share (ci/compose.yaml),
# so a write from 1 checkout's project code would reach the others, which the first rule cannot see when only download
# and get mount them read-write. The second rule is that an external volume is never mounted read-write by the first 4.
# The config is read with those volumes external, as on a developer machine, whatever the Makefile passed, so the rule
# holds when CI runs it with per-project volumes.
set -euo pipefail

cd "$(dirname "$0")/.."
: "${PROJECT:?PROJECT is the compose project name, as in the Makefile}"

# The fixed project name tla-ci names volumes that survive the job, among them the writable Go build cache and cargo
# target, so a runner that keeps its Docker daemon between jobs would hand 1 PR's files to the next job's build (#988).
# Only a one-job VM, which is thrown away after the job, may use it, and it says so in its marker. A machine without
# the marker fails too, because it is no tla-ci runner and has no reason to use the name.
if [[ $PROJECT == tla-ci && $(head -n 1 /etc/tla-ci/marker 2>/dev/null || true) != kind=one-job ]]; then
	echo "cache-isolation.sh: fails:"
	echo "PROJECT=tla-ci is the fixed name for a one-job VM, and /etc/tla-ci/marker does not say kind=one-job here"
	exit 1
fi
config=$(HOST_UID=$(id -u) HOST_GID=$(id -g) TLA_SHARED_VOLUMES=true TLA_GOMOD_VOLUME=tla-shared-check-gomod TLA_CARGO_REGISTRY_VOLUME=tla-shared-check-cargo-registry \
	docker compose -p "$PROJECT" -f ci/compose.yaml config --format json)

report=$(jq -r '
	def vols($s): [.services[$s].volumes[]? | select(.type == "volume")];
	["build", "e2e-build", "root", "swift"] as $untrusted | ["write", "get", "download"] as $trusted
	| ([.services | keys[] | select(. as $s | ($untrusted + $trusted) | index($s) | not)]) as $unknown
	| ([.volumes | to_entries[] | select(.value.external // false) | .key]) as $shared
	| if (vols("build") | length) == 0 then "the build service mounts no volume, so the config was not read as expected"
	  elif ($shared | length) == 0 then "no volume is external, so the config was not read as expected"
	  elif ($unknown | length) > 0 then "\($unknown | join(", ")) is in neither list in ci/cache-isolation.sh, so its mounts were not checked"
	  else
		([$untrusted[] as $u | vols($u)[] | select((.read_only // false) | not) | .source] | unique) as $written
		| ([$trusted[] as $t | vols($t)[] | select(.source as $v | $written | index($v)) | "\($t) mounts \(.source) at \(.target), which project code can write"]
		  + [$untrusted[] as $u | vols($u)[] | select((.read_only // false) | not) | select(.source as $v | $shared | index($v)) | "\($u) mounts \(.source) at \(.target) read-write, and every checkout shares that volume"])
		| join("\n")
	  end' <<<"$config")

if [[ -n $report ]]; then
	printf 'cache-isolation.sh: fails:\n%s\n' "$report"
	exit 1
fi
echo "cache-isolation.sh: no volume that build, e2e-build, root or swift writes is mounted by write, get or download, and none that every checkout shares"
