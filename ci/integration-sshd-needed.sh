#!/usr/bin/env bash
# Prints "true" when the checked-out commit differs from main in a path listed in ci/integration-sshd-inputs, and "false" otherwise.
# integration-sshd is the longest tier and builds only what those paths hold, so a change elsewhere cannot alter its result. The
# workflow runs it after its checkout, which fetched main as refs/remotes/origin/main.
#
# A line of ci/integration-sshd-inputs ending in / is a directory prefix and any other line is a file. The Go part of the list is the
# set of in-repo packages that the binaries and tests `make integration-sshd` builds import, from `go list -deps -test`, with
# internal/host as a whole. A package that is missing from the list only makes integration-sshd skip a change it could have caught; integration-sshd reports on a PR
# and does not gate its merge. A git failure stops the script, so the step fails instead of skipping.
#
# --no-renames lists a renamed file under both names, so a file moved out of a listed path still counts.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
base=$(git merge-base refs/remotes/origin/main HEAD)
changed=$(git diff --no-renames --name-only "$base" HEAD)

needed=false
while IFS= read -r f && [[ $needed == false ]]; do
	while IFS= read -r p; do
		[[ -n $p ]] || continue
		if [[ $p == */ && $f == "$p"* ]] || [[ $f == "$p" ]]; then
			needed=true
			break
		fi
	done <"$here/integration-sshd-inputs"
done < <(printf '%s\n' "$changed")
echo "$needed"
