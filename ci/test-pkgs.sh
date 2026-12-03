#!/usr/bin/env bash
# Prints the packages that `make test` runs on a PR, one import path per line, or "./..." when that is every package. A
# package is left out only when nothing it can reach changed, so a PR that edits one package runs that package, its
# importers, and the packages whose tests read Go source by path (see SOURCE_READER_PATTERN). Pushes to main, the
# nightly and the release tag run every package, and `make test` calls this script only when TEST_SKIP_UNREACHED is
# set, which only a PR's t0 does. The reason for each decision goes to stderr, so a red main can be traced to the PR
# that skipped the package. `make test` runs it inside the build container after `make download`, because only the
# container has go, git and the module cache. The checkout fetched main as refs/remotes/origin/main.
#
# Every package is run when:
#   - a changed path is the Makefile, a workflow or anything under ci/, a .go file included. ci/rootcheck and
#     ci/testlines are packages of the main module, but they are part of how the checks run, so a change to one is not
#     judged by its importers (decides_how_checks_run in diff-lib.sh).
#   - a changed file is not a .go file. Tests read files by path (cmd/tilism's reads JSON.md, others read spec/ and
#     testvectors/), a //go:embed names files, and go.mod and go.sum decide what builds, so a list of the paths that
#     matter would go stale, and the rule is "anything but Go". A .go file is also read by path, by the source readers
#     below, and does not escape that way.
#   - a changed .go file is in a directory that no package of the checked-out commit lists: a deleted package, or a
#     directory whose files a build tag excludes (internal/difffuzz, behind difffuzz, is one). This script cannot
#     place that file, so it places no skip on it. A .go file under testdata/ is such a file, because go build never
#     reads it and no package lists its directory.
#   - the diff is empty, or any command fails (see diff-lib.sh).
#
# Otherwise a package runs when a changed directory is in its test graph: the package, what it imports, and what its
# own tests and its external test package (the _test one) import. That is the Deps that `go list -test` gives for the
# package, for its test variant and external test package (named with a ForTest field), and for its test binary
# (path.test), so the lines of 1 package are merged. go list reads the checked-out tree as the tests will see it, so a
# PR that adds an import is judged on the graph it makes. That graph is the container's own platform with no build tag,
# which is what `make test` builds. An import that a file reaches only under a tag or another GOOS (a _freebsd.go file,
# say) is not in it, so a package that imports a changed one only that way is not run for it. The deps_test.go files of
# cmd/tilism, cmd/tlmaccess-syncd, calayout, spool and sshsig do run `go list -deps` under other GOOS values, but they
# are selected through the graph above like any test, so they see such an import only when their own graph changed.
#
# The import graph does not hold a test that reads .go files by path, such as repocheck's walk of every tracked file or
# a gate that parses the sources of cmd/. So a .go change also runs every package whose tests do (the source readers),
# found at run time in the checked-out commit and not from a list, and logged when it adds one to the selection.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=ci/diff-lib.sh
source "$here/diff-lib.sh"
fail_closed './...'

# SOURCE_READER_PATTERN is the extended regexp that `git grep -E` runs over the _test.go files to find the tests that
# read Go source outside their own import graph, by path: a parse of source files (go/parser, go/ast, go/packages,
# go/build), a path with a ".go" file name in a string, a "*.go" glob, and a comparison or suffix test against ".go".
# It finds a literal in the test file and nothing else, so it cannot see a path that the test assembles in another
# way, such as a name built from parts or read from a constant of another package. Such a test runs only when its own
# graph changes, and the run of every package on main is the backstop.
#
# The last alternative names a test-support function that reads Go source for its caller, the one case that the
# alternatives above cannot see, because the test that calls it holds no go/parser import or .go path of its own:
# nonettest.NoNetworkCallsOutside reads the .go files of every package its caller links. To find another, grep the
# non-test files of the test-support packages (internal/*test, testvectors/vectest) for go/parser, go/ast, os.ReadFile
# or WalkDir over .go files, and name each exported function that does so for a package other than its caller's. A
# function that reads a file of its caller's own package needs no name, since a change there runs the caller anyway:
# vectest.Check parses the ErrorsFile of the package that calls it.
SOURCE_READER_PATTERN='"go/(parser|ast|packages|build)"|"[^" ]*/[^" ]*\.go"|"\*\.go"|[=!]= *"\.go"|HasSuffix\([^)]*"\.go"\)|Join\([^)]*"[^"]+\.go"|nonettest\.NoNetworkCallsOutside\('

# every_package answers "./...", with the reason that the script puts in the log.
every_package() {
	log "running every package: $*"
	answer './...'
	exit 0
}

# dir_of prints the directory of a path, with "." for a file at the top of the repository.
dir_of() {
	if [[ $1 == */* ]]; then
		echo "${1%/*}"
	else
		echo .
	fi
}

# unique_dirs sets UNIQUE_DIRS to the directory of each path given, once, in the order they first appear. The key of an
# associative array is the directory as it is, so a name with a space is not mistaken for 2.
unique_dirs() {
	local -A seen=()
	local f d
	UNIQUE_DIRS=()
	for f in "$@"; do
		d=$(dir_of "$f")
		[[ -z ${seen["$d"]+x} ]] || continue
		seen["$d"]=1
		UNIQUE_DIRS+=("$d")
	done
}

# changed_go_dirs leaves each directory with a changed .go file in CHANGED_DIRS, once, or runs every package at the
# first file that is not Go source or that decides how the checks run.
changed_go_dirs() {
	local f
	for f in "${CHANGED_FILES[@]}"; do
		if decides_how_checks_run "$f"; then
			every_package "$f decides how the checks are built and run, whatever it is written in"
		fi
		[[ $f == *.go ]] || every_package "$f is not a .go file"
	done
	unique_dirs "${CHANGED_FILES[@]}"
	CHANGED_DIRS=("${UNIQUE_DIRS[@]}")
}

# find_reader_dirs leaves each directory with a _test.go file that SOURCE_READER_PATTERN matches in READER_DIRS, once.
# git grep exits 1 for no match, which is an answer; any other status fails the script, so every package runs. A name
# that git still C-quotes with core.quotePath off (one with a quote, a backslash or a control character) starts with a
# double quote, and would be taken for a directory that no package lists and dropped, so it fails the script too.
find_reader_dirs() {
	local files paths status=0
	files=$(git -c core.quotePath=false grep -l -E -e "$SOURCE_READER_PATTERN" -- '*_test.go') || status=$?
	((status <= 1)) || give_up "git grep for the tests that read Go source failed with status $status"
	[[ $'\n'"$files" != *$'\n"'* ]] || give_up "git grep names a test file with a quoted path, which this script cannot place"
	READER_DIRS=()
	[[ -n $files ]] || return 0
	mapfile -t paths <<<"$files"
	unique_dirs "${paths[@]}"
	READER_DIRS=("${UNIQUE_DIRS[@]}")
}

# read_listing sets MODULE and LISTING, 1 line for each package, test variant and test binary that go list gives, as
# " package dep dep ... ", with a space at each end so that a whole word is found by " word ". The Deps of a test
# variant hold entries with a bracketed second word, such as "dep [pkg.test]", which is dep rebuilt against pkg's test
# files because dep imports pkg. The first word of one matches a search, which is right: pkg's test binary links that
# build of dep, so a change to dep's directory reaches it. There is no -e, so a package that fails to load fails the
# call. It is called on its own line and not inside a $(...) (see diff-lib.sh).
read_listing() {
	MODULE=$(go list -m)
	LISTING=$(go list -test -f ' {{if .ForTest}}{{.ForTest}}{{else}}{{.ImportPath}}{{end}} {{join .Deps " "}} ' ./...)
}

# packages_of prints the import path of each package that the listing lines on stdin belong to, once. Its first word is
# the package, less the .test of a test binary.
packages_of() {
	sed -E 's/^ ([^ ]+) .*/\1/; s/\.test$//' | sort -u
}

# import_path_of prints the import path that go list gives for the directory d.
import_path_of() {
	if [[ $1 == . ]]; then
		echo "$MODULE"
	else
		echo "$MODULE/$1"
	fi
}

# word_of prints the directory d as the word that go list gives for its package, with the spaces around it.
word_of() {
	echo " $(import_path_of "$1") "
}

# in_lines succeeds when the line $2 is one of the lines of $1.
in_lines() {
	[[ $'\n'"$1"$'\n' == *$'\n'"$2"$'\n'* ]]
}

# lines_with takes the words, as -e options of grep, and prints the lines of the listing that hold any. grep exits 1
# for no line, which is an answer here; any other failure fails.
lines_with() {
	grep -F "$@" <<<"$LISTING" || [[ $? -eq 1 ]]
}

# readers_to_add takes the lines of every package ($1) and of the selected ones ($2), and sets READERS_ADDED to the
# import path of each package in READER_DIRS that is in the first and not in the second. A directory that no package
# of the module lists, such as ci/licences, a module of its own, is logged and left out.
readers_to_add() {
	local d pkg
	READERS_ADDED=()
	for d in "${READER_DIRS[@]}"; do
		pkg=$(import_path_of "$d")
		if ! in_lines "$1" "$pkg"; then
			log "not a reader to run: $d holds a _test.go file that matches SOURCE_READER_PATTERN, and no package of $MODULE lists it"
		elif ! in_lines "$2" "$pkg"; then
			READERS_ADDED+=("$pkg")
		fi
	done
}

load_changed_files
changed_go_dirs
read_listing
find_reader_dirs

options=()
for d in "${CHANGED_DIRS[@]}"; do
	word=$(word_of "$d")
	grep -qF -e "$word" <<<"$LISTING" || every_package "$d holds a changed .go file, and no package of this commit lists it"
	options+=(-e "$word")
done

# Each changed directory was found in the listing above, so hit_lines holds at least 1 line and selected at least 1
# package.
hit_lines=$(lines_with "${options[@]}")
all=$(packages_of <<<"$LISTING")
selected=$(packages_of <<<"$hit_lines")

readers_to_add "$all" "$selected"
if ((${#READERS_ADDED[@]} > 0)); then
	log "also running ${READERS_ADDED[*]#"$MODULE"/}: their tests read .go files by path, which a .go change can break without touching their import graph"
	selected=$(printf '%s\n' "$selected" "${READERS_ADDED[@]}" | sort -u)
fi

skipped=()
while IFS= read -r pkg; do
	in_lines "$selected" "$pkg" || skipped+=("${pkg#"$MODULE"/}")
done <<<"$all"

log "running $(wc -l <<<"$selected") of $(wc -l <<<"$all") packages, those whose test graph holds a changed directory (${CHANGED_DIRS[*]}), and the readers of Go source"
log "skipped, because no changed directory is in their test graph: ${skipped[*]:-none}"
answer "$selected"
