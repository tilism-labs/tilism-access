#!/usr/bin/env bash
# Prints "yes" when the checked-out commit differs from main in a path that integration-root or e2e-vm can see, and "no" otherwise. integration-root and
# e2e-vm are the costly tiers, each on a thrown-away VM, and they test the host side: the host packages and the CA, the
# tlmaccess-* binaries, the packaging, and e2e-vm's own tests. A change elsewhere cannot alter their result, and check still
# runs on it. The workflow runs it after its checkout, which fetched main as refs/remotes/origin/main.
#
# The paths are ci/e2e-vm-inputs, read as ci/integration-sshd-needed.sh reads ci/integration-sshd-inputs: a line ending in / is a directory prefix and any
# other line is a file. It holds every in-repo package that integration-root and e2e-vm build from, and what
# changes how they build or run (the CI directory, the workflows, the Makefile and the module files). A new import
# needs an edit to the list. On top of the list, every directory that holds a TestRoot test counts, found at
# run time in both the base and the checked-out tree, so that a new root test is run without an edit to the list, and a
# deleted one still counts as a change. An e2e-vm-relevant change outside both goes unseen until the nightly run.
#
# A git failure stops the script, so the step that runs it can fail or fall back to "yes", and never to a silent "no".
# --no-renames lists a renamed file under both names, so a file moved out of a listed path still counts.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
base=$(git merge-base refs/remotes/origin/main HEAD)
changed=$(git diff --no-renames --name-only "$base" HEAD)

# git grep exits 1 when nothing matches, which is not a failure here; any other status is.
root_test_files() {
	git grep -l -e '^func TestRoot' "$1" -- '*_test.go' || [[ $? -eq 1 ]]
}

# The directory of a path, with "." for a file at the top of the repository.
dir_of() {
	if [[ $1 == */* ]]; then
		echo "${1%/*}"
	else
		echo .
	fi
}

# Each is a plain assignment, because a failure inside a process substitution would not stop the script.
base_roots=$(root_test_files "$base")
head_roots=$(root_test_files HEAD)
root_dirs=()
while IFS= read -r line; do
	[[ -n $line ]] || continue
	root_dirs+=("$(dir_of "${line#*:}")")
done < <(printf '%s\n%s\n' "$base_roots" "$head_roots")

needed=no
while IFS= read -r f && [[ $needed == no ]]; do
	while IFS= read -r p; do
		[[ -n $p ]] || continue
		if [[ $p == */ && $f == "$p"* ]] || [[ $f == "$p" ]]; then
			needed=yes
			break
		fi
	done <"$here/e2e-vm-inputs"
	for d in "${root_dirs[@]}"; do
		if [[ $(dir_of "$f") == "$d" ]]; then
			needed=yes
			break
		fi
	done
done < <(printf '%s\n' "$changed")
echo "$needed"
