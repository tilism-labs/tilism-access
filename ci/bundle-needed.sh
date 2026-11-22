#!/usr/bin/env bash
# Prints "true" when the checked-out commit differs from main in anything that can change the result of pkg/bundle's
# tests, and "false" when it cannot. pkg/bundle's tests are most of `make test`, so a PR that cannot reach them skips
# them, and the push to main runs every package, which catches a path this list misses. `make test` runs it inside the
# build container after `make download`, because only the container has go, git and the module cache; the checkout
# fetched main as refs/remotes/origin/main.
#
# What reaches the tests: the directory of every in-repo package in `go list -deps -test ./pkg/bundle`, computed at the
# checked-out commit, so a PR that adds an import touches the importing package and is caught; all of testvectors/;
# go.mod and go.sum; the Makefile and the workflows; and ci/, which builds the image that supplies ssh-keygen (the tests
# exec it) and sets the scratch path in compose.yaml.
#
# Any failure prints "true", because a failure to decide must never skip a test. --no-renames lists a renamed file
# under both names, so a file moved out of a listed path still counts.
# No -E: a $(...) must not inherit the trap, or its failure would put "true" into the variable it assigns.
set -euo pipefail
trap 'echo true; exit 0' ERR

base=$(git merge-base refs/remotes/origin/main HEAD)
changed=$(git diff --no-renames --name-only "$base" HEAD)
root=$(go list -m -f '{{.Dir}}')

# The test binary's generated main package and the external test package are in the graph too; only the main module's
# packages are kept, and their absolute directories are made relative to the module root. The list goes through a
# variable, because a failure inside process substitution does not stop the script.
dirs=$(go list -deps -test -f '{{if .Module}}{{if .Module.Main}}{{.Dir}}{{end}}{{end}}' ./pkg/bundle | sort -u)
paths=(go.mod go.sum Makefile ci/ .forgejo/workflows/ testvectors/)
while IFS= read -r dir; do
	[[ -n $dir ]] || continue
	paths+=("${dir#"$root"/}/")
done <<<"$dirs"

needed=false
while IFS= read -r f; do
	[[ -n $f ]] || continue
	for p in "${paths[@]}"; do
		if [[ $p == */ && $f == "$p"* ]] || [[ $f == "$p" ]]; then
			needed=true
			break 2
		fi
	done
done <<<"$changed"
echo "$needed"
