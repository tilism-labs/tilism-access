#!/usr/bin/env bash
# Reports that the nightly workflow is red, on the one open issue titled "Nightly T1/T3 is red": it comments on
# that issue when one is open, and opens it otherwise, so a red night that follows another adds a comment and never a
# second issue. The comment names the failed jobs, the commit and the run, so that the
# owner of the e2e lab is notified and not the author of the last merge. Nothing closes the issue; whoever fixes the
# night closes it, and the next red night opens a new one.
#
# The workflow passes SERVER, REPO, TOKEN (the job's own token), SHA, RUN_URL, and the result of each job as T1_RESULT,
# T3_RESULT and MEMTEST_RESULT. The token goes to curl in a config on stdin, so it is in no command line. A failure of
# the API stops the script with 1 line on stderr and a non-zero exit, so that a run that could not report shows it; the
# run is red already.
set -uo pipefail

title='Nightly T1/T3 is red'
owner=tlmaccess-architect

fail() {
	echo "nightly-report: $*" >&2
	exit 1
}

for v in SERVER REPO TOKEN SHA RUN_URL T1_RESULT T3_RESULT MEMTEST_RESULT; do
	[[ -n ${!v:-} ]] || fail "$v is not set"
done

# api METHOD PATH [JSON]: prints the response body, and fails on any HTTP status of 400 or more.
api() {
	local method=$1 path=$2 data=${3:-}
	local args=(-fsS --max-time 30 --retry 2 -X "$method" -K -)
	[[ -z $data ]] || args+=(-H 'Content-Type: application/json' -d "$data")
	printf 'header = "Authorization: token %s"\n' "$TOKEN" | curl "${args[@]}" "$SERVER/api/v1/repos/$REPO/$path"
}

failed=()
[[ $T1_RESULT == success ]] || failed+=(t1)
[[ $T3_RESULT == success ]] || failed+=(t3)
[[ $MEMTEST_RESULT == success ]] || failed+=(memtest)
((${#failed[@]} > 0)) ||
	fail "no job failed (t1 $T1_RESULT, t3 $T3_RESULT, memtest $MEMTEST_RESULT), so there is nothing to report"
names=$(printf '%s, ' "${failed[@]}")
names=${names%, }

body="The nightly run failed in ${names} on commit ${SHA:0:12}: ${RUN_URL}"$'\n\n'"@${owner}"

open=$(api GET "issues?state=open&type=issues&limit=50&q=Nightly") || fail "could not list the open issues"
number=$(jq -r --arg t "$title" '[.[] | select(.title == $t)] | sort_by(.number) | .[0].number // empty' <<<"$open") ||
	fail "could not read the list of open issues"

if [[ -n $number ]]; then
	payload=$(jq -cn --arg b "$body" '{body: $b}')
	api POST "issues/$number/comments" "$payload" >/dev/null || fail "could not comment on issue #$number"
	echo "nightly-report: commented on issue #$number"
else
	payload=$(jq -cn --arg t "$title" --arg b "$body" '{title: $t, body: $b}')
	created=$(api POST issues "$payload") || fail "could not open the issue"
	echo "nightly-report: opened issue #$(jq -r '.number' <<<"$created")"
fi
