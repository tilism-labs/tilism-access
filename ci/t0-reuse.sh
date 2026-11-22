#!/usr/bin/env bash
# Prints "yes" when T0 already passed on a PR head whose file tree is the tree of the checked-out commit, and "no" in
# every other case. The workflow runs it on a push to main, after its checkout, and skips `make t0` on "yes".
#
# Merges into main are squash merges whose subject ends in "(#N)". When the PR's head was up to date with main, the
# squash commit has the head's tree, so a second T0 would run the same files again. When main had moved, the trees
# differ and T0 runs in full, because that run is what catches a merge that is green only against an older main. Any
# failure to check, such as an API error or a failed fetch, also prints "no", so a broken check can only cost time.
#
# The reason goes to stderr in one line for the job log, and the workflow writes that line into a step output, so curl's
# and git's own messages are kept off stderr: a second line breaks the output file's format (run 1694, a 403 from the
# API). It reads SERVER, REPO and TOKEN from the environment, as the
# workflow's checkout step does, and sends the token in a curl config on stdin and a git config in the environment, so
# it is in no command line.
set -uo pipefail

context='t0 / t0 (pull_request)'

api() {
	printf 'header = "Authorization: token %s"\n' "$TOKEN" |
		curl -fs --max-time 30 --retry 2 -K - "$SERVER/api/v1/repos/$REPO/$1"
}

# Returns 0 to reuse and 1 to run T0, and says why on stderr either way.
decide() {
	local subject n head tree status
	if [[ -z ${SERVER:-} || -z ${REPO:-} || -z ${TOKEN:-} ]]; then
		echo "t0-reuse: SERVER, REPO or TOKEN is not set" >&2
		return 1
	fi
	subject=$(git log -1 --format=%s HEAD) || return 1
	if [[ ! $subject =~ \(#([0-9]+)\)$ ]]; then
		echo "t0-reuse: subject does not end in (#N)" >&2
		return 1
	fi
	n=${BASH_REMATCH[1]}
	head=$(api "pulls/$n" | jq -er '.head.sha | select(test("^[0-9a-f]{40}$"))') || {
		echo "t0-reuse: no head sha for #$n from the API" >&2
		return 1
	}
	GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.extraHeader GIT_CONFIG_VALUE_0="Authorization: token $TOKEN" \
		git fetch -q --no-tags origin "$head" >/dev/null 2>&1 || {
		echo "t0-reuse: could not fetch #$n head ${head:0:7}" >&2
		return 1
	}
	tree=$(git rev-parse --verify -q "$head^{tree}") || {
		echo "t0-reuse: no tree for #$n head ${head:0:7}" >&2
		return 1
	}
	if [[ $tree != "$(git rev-parse 'HEAD^{tree}')" ]]; then
		echo "t0-reuse: tree differs from #$n head ${head:0:7}" >&2
		return 1
	fi
	# The newest status of the context decides, so a rerun of a red run replaces it.
	status=$(api "commits/$head/statuses?limit=50" |
		jq -er --arg c "$context" '[.[] | select(.context == $c)] | max_by(.id) | .status') || {
		echo "t0-reuse: no $context status on #$n head ${head:0:7}" >&2
		return 1
	}
	if [[ $status != success ]]; then
		echo "t0-reuse: #$n head ${head:0:7} has $context $status" >&2
		return 1
	fi
	echo "t0-reuse: tree equals #$n head ${head:0:7}, which passed $context" >&2
}

if decide; then
	echo yes
else
	echo no
fi
