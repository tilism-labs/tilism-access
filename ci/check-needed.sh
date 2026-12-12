#!/usr/bin/env bash
# Usage: ci/check-needed.sh licences
# Prints "true" when the checked-out commit differs from main in something that can change that check's result, and
# "false" when it cannot. `make check` runs it on a PR (TEST_SKIP_UNREACHED set) and skips a check only on "false". Pushes
# to main, the nightly and the release tag run every check, which also catches what a rule here misses. The reason goes
# to stderr, so a red main can be traced to the PR that skipped the check. It needs only git and runs on the host. The
# checkout fetched main as refs/remotes/origin/main.
#
# licences lists the licence of each module in the build graph, and runs golangci-lint in ci/licences with the root
# .golangci.yml. It is needed when the Makefile, anything in ci/ (of any type) or a workflow changes, because those
# decide how it is built and run (decides_how_checks_run in diff-lib.sh, which test-pkgs.sh shares), and for every
# changed file that is not a .go file (a go.mod, a go.sum and that config among them), the fail-safe form. A .go file
# outside ci/ that adds an import of a module that go.mod already lists, but that no build of the platforms reached
# before, is not seen here, and the run on main sees it.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=ci/diff-lib.sh
source "$here/diff-lib.sh"
fail_closed true

# reached_by succeeds when a change to the file $2 can change the result of the check $1, and then leaves the reason
# in REASON. It is called as an `if` condition, so it runs no command whose failure matters.
reached_by() {
	local check=$1 f=$2
	if decides_how_checks_run "$f"; then
		REASON="$f decides how the check is built and run"
		return 0
	fi
	case $check in
	licences)
		[[ $f != *.go ]] || return 1
		REASON="$f is not a .go file, and licences runs golangci-lint with the root .golangci.yml and reads go.mod and go.sum"
		;;
	*) give_up "unknown check '$check', which is not licences" ;;
	esac
}

# why_not prints what a diff holds when no file of it reaches the check $1.
why_not() {
	case $1 in
	licences) echo "every changed file is a .go file outside ci/" ;;
	esac
}

check=${1:-}
load_changed_files
for f in "${CHANGED_FILES[@]}"; do
	if reached_by "$check" "$f"; then
		log "$check runs: $REASON"
		answer true
		exit 0
	fi
done
log "$check skipped: $(why_not "$check") (${#CHANGED_FILES[@]} files changed)"
answer false
