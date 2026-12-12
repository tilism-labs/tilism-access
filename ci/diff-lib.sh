#!/usr/bin/env bash
# Sourced by ci/test-pkgs.sh and ci/check-needed.sh, which decide what a PR's check can skip from the files its diff
# changes. It holds what both need: the diff against the merge base with main, and the answer that a failure gives.
# It sets no shell option, so the script that sources it sets `set -euo pipefail` first. The checkout fetched main as
# refs/remotes/origin/main.
#
# A script answers once, with `answer`, after it has decided everything. Whatever stops it before that, a failed command
# under set -e or a call to `give_up`, makes the EXIT trap print the answer that skips nothing and exit 0, so a failure
# to decide never skips a test. The guard is an EXIT trap and not an ERR trap, because an ERR trap is not inherited by a
# function without set -E, and with set -E it would also run inside a $(...) and put the fallback into the variable
# that the substitution assigns. An EXIT trap is run in neither. By the same rule, set -e is off inside a $(...), so a
# function that runs more than one command is called on its own line and leaves its result in a variable, never in a
# $(...).

# log writes a line to stderr, which is what a job's log shows, with the script's name in front.
log() {
	printf '%s: %s\n' "$(basename "$0")" "$*" >&2
}

# fail_closed takes the answer that skips nothing, and prints it on any exit before `answer`.
fail_closed() {
	FALLBACK=$1
	ANSWERED=false
	trap 'status=$?; if [[ $ANSWERED != true ]]; then log "could not decide (status $status), so nothing is skipped"; echo "$FALLBACK"; exit 0; fi' EXIT
}

# give_up stops the script, after a line that says why, with the answer that skips nothing.
give_up() {
	log "$*"
	exit 1
}

# answer prints the script's answer, and is the last thing it does.
answer() {
	ANSWERED=true
	echo "$1"
}

# decides_how_checks_run succeeds for a path that builds and runs every check, in whatever language it is written: the
# Makefile, anything under ci/ (which holds Go packages of the main module, such as ci/rootcheck, beside scripts and the
# build image), and the workflows. A change to one can alter any check's result, so no script skips on it.
decides_how_checks_run() {
	[[ $1 == Makefile || $1 == ci/* || $1 == .forgejo/* ]]
}

# load_changed_files leaves the files that the checked-out commit changes since it met main in CHANGED_FILES, one
# element each. --no-renames lists a renamed file under both names, so a file moved out of a path still counts there.
# core.quotePath=false leaves non-ASCII names as they are, and git still quotes a name that holds a double quote, a
# backslash or a control character, which then starts with a double quote and matches no rule here. Such a name is a
# path that cannot be classified, so it is a reason to give up, as is an empty diff, which means the base is wrong,
# since a PR changes something.
load_changed_files() {
	local base changed
	base=$(git merge-base refs/remotes/origin/main HEAD)
	changed=$(git -c core.quotePath=false diff --no-renames --name-only "$base" HEAD)
	[[ -n $changed ]] || give_up "the diff against main is empty, so the base is not what it should be"
	[[ $'\n'"$changed" != *$'\n"'* ]] || give_up "the diff names a file with a quoted path, which this script cannot classify"
	mapfile -t CHANGED_FILES <<<"$changed"
}
