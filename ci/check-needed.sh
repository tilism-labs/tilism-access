#!/usr/bin/env bash
# Usage: ci/check-needed.sh decode|licences
# Prints "true" when the checked-out commit differs from main in something that can change that check's result, and
# "false" when it cannot. `make t0` runs it on a PR (TEST_SKIP_UNREACHED set) and skips a check only on "false". Pushes
# to main, the nightly and the release tag run every check, which also catches what a rule here misses, such as a new
# advisory against an unchanged Cargo.lock, which decode's cargo deny reads live. The reason goes to stderr, so a red
# main can be traced to the PR that skipped the check. It needs only git and runs on the host. The checkout fetched main
# as refs/remotes/origin/main.
#
# Both checks are needed when the Makefile, anything in ci/ (of any type) or a workflow changes, because those decide
# how they are built and run (decides_how_checks_run in diff-lib.sh, which test-pkgs.sh shares). Besides that:
#   - decode runs the Rust workspace in decode/ and the Swift test through it. It is not needed only when every
#     changed file is a .go file outside decode/ that decode/ does not name by its path. Nothing in decode/ reads a .go
#     file by any other route (no build.rs, and no include_str! of one), but it reads other files outside decode/ by
#     path: spec/*.md, testvectors/, pkg/texts/strings.json, and 1 .go file, internal/rootgroups/rootgroups.go, which a
#     test of the roles' table parses. A rule that is "not needed for any .go file" would skip that test, and a list of
#     the paths would go stale, so a .go file counts when decode/ holds its path, and every file that is not .go counts.
#     The test TestDecodeNamesEveryGoFileItReadsByItsPath in internal/repocheck fails when decode/ reads a .go file
#     whose path is not in the source whole, which is the case that this rule could not see.
#   - licences lists the licence of each module in the build graph, and runs golangci-lint in ci/licences with the root
#     .golangci.yml, so it is needed for every changed file that is not a .go file (a go.mod, a go.sum and that config
#     among them), the fail-safe form that decode uses. A .go file outside ci/ that adds an import of a module that
#     go.mod already lists, but that no build of the platforms reached before, is not seen here, and the run on main
#     sees it.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=ci/diff-lib.sh
source "$here/diff-lib.sh"
fail_closed true

# names_in_decode succeeds when a file of decode/ at the checked-out commit holds the path $1. git grep exits 1 for no
# match, which is an answer; any other status is a failure, which stops the script, because this function runs as an
# `if` condition, where set -e does not.
names_in_decode() {
	local status=0
	git grep -qF -e "$1" HEAD -- decode/ || status=$?
	case $status in
	0) return 0 ;;
	1) return 1 ;;
	*) give_up "git grep failed (status $status)" ;;
	esac
}

# reached_by succeeds when a change to the file $2 can change the result of the check $1, and then leaves the reason
# in REASON. It is called as an `if` condition, so it runs no command whose failure matters except names_in_decode.
reached_by() {
	local check=$1 f=$2
	if decides_how_checks_run "$f"; then
		REASON="$f decides how the check is built and run"
		return 0
	fi
	case $check in
	decode)
		if [[ $f == decode/* ]]; then
			REASON="$f is in decode/"
		elif [[ $f != *.go ]]; then
			REASON="$f is not a .go file, and decode reads files outside decode/ by path"
		elif names_in_decode "$f"; then
			REASON="decode/ names $f"
		else
			return 1
		fi
		;;
	licences)
		[[ $f != *.go ]] || return 1
		REASON="$f is not a .go file, and licences runs golangci-lint with the root .golangci.yml and reads go.mod and go.sum"
		;;
	*) give_up "unknown check '$check', which is neither decode nor licences" ;;
	esac
}

# why_not prints what a diff holds when no file of it reaches the check $1.
why_not() {
	case $1 in
	decode) echo "every changed file is a .go file outside decode/ that decode/ does not name" ;;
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
