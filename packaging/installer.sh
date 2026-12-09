#!/bin/sh
# The installer installs Tilism Access on a server that has none and starts the server's join.
# The owner's copied command checked this file's SHA-256 before sudo ran it, and packaging.Installer rendered the 4
# values below into it at release prep, so they are as trusted as the command. Everything that it downloads comes from a
# host that is not: nothing of the release runs until SHA256SUMS verifies under the key that this file carries, every file
# that it fetched has the SHA-256 that the list gives, and the release's signed VERSION is not below this installer's own.
#
# It is the only verifier of a first install, since the release's own verifier would vouch for itself, and it applies the
# rules of internal/release's Verify to the files it fetches: the line grammar, no reserved or repeated name, no file of
# another platform, every file that the target needs, and each file's hash. It fetches only the names that the verified
# list holds, into a root-owned directory of mktemp -d, so the directory holds no entry that the list does not name. Then
# it writes its own key as release.pub, runs the release's install.sh, and runs `tlmaccess-apply join`, passing
# `--coordinator URL --pin PIN` and `--expect-account CHECK` through when it was given them.
set -eu

# The caller's environment is not ours to trust, as in install.sh, so the script starts itself once more under env -i.
# /usr/local/bin is on the PATH for FreeBSD's curl, which is a package there.
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin
export PATH
if [ "${TLMACCESS_INSTALLER_ENV_CLEAN-}" != 1 ]; then
	exec env -i PATH="$PATH" LC_ALL=C TLMACCESS_INSTALLER_ENV_CLEAN=1 /bin/sh -- "$0" "$@"
fi
unset TLMACCESS_INSTALLER_ENV_CLEAN ENV BASH_ENV CDPATH IFS TMPDIR
export LC_ALL=C
umask 077

# What release prep rendered (packaging.Installer): this installer's version, the base URL that the releases are under, the
# release keys as ssh-keygen's allowed signers, and the same keys as the release.pub that install.sh reads.
INSTALLER_VERSION=@VERSION@
BASE=@BASE@
SIGNERS=@SIGNERS@
RELEASE_PUB=@RELEASE_PUB@

NAMESPACE=tlmaccess-release
# The caps of internal/release: SHA256SUMS, its signature, and a file of a release (release.MaxFile).
MAX_SUMS=65536
MAX_SIG=8192
MAX_FILE=268435456
# The longest a download may take, in seconds.
MAX_TIME=600

WORK=
say() { printf 'Tilism Access installer: %s\n' "$*"; }
die() {
	printf 'Tilism Access installer: %s\n' "$*" >&2
	exit 1
}
cleanup() {
	status=$?
	trap - EXIT
	if [ -n "$WORK" ]; then
		rm -rf -- "$WORK"
	fi
	exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# clip TEXT prints TEXT with its unprintable bytes dropped and at most 120 bytes, for a refusal that quotes the server.
clip() { printf '%s' "$1" | tr -cd '[:print:]' | cut -c1-120; }

# check_args refuses any arguments but none, or `--coordinator URL --pin PIN` and optionally `--expect-account CHECK`, in
# that order. The values are join's to judge, and so is whether a join with no terminal has its account check.
check_args() {
	_usage="it takes no arguments, or --coordinator URL --pin PIN [--expect-account CHECK]"
	case $# in
	0) ;;
	4) [ "$1" = --coordinator ] && [ "$3" = --pin ] || die "$_usage" ;;
	6) [ "$1" = --coordinator ] && [ "$3" = --pin ] && [ "$5" = --expect-account ] || die "$_usage" ;;
	*) die "$_usage" ;;
	esac
}

# find_target sets TARGET to the release platform of this server (release.Targets), SBIN to where install.sh puts
# tlmaccess-apply, and HASH to the command that prints a file's SHA-256 alone.
find_target() {
	case $(uname -s) in
	Linux) _os=linux SBIN=/usr/sbin HASH=sha256_linux ;;
	FreeBSD) _os=freebsd SBIN=/usr/local/sbin HASH=sha256_freebsd ;;
	*) die "Tilism Access installs on Linux and FreeBSD only, and this is $(clip "$(uname -s)")" ;;
	esac
	case $_os-$(uname -m) in
	linux-x86_64 | freebsd-amd64) TARGET=$_os-amd64 ;;
	linux-aarch64) TARGET=linux-arm64 ;;
	*) die "Tilism Access has no release for $_os on $(clip "$(uname -m)")" ;;
	esac
}

sha256_linux() { sha256sum -- "$1" | cut -d' ' -f1; }
sha256_freebsd() { sha256 -q -- "$1"; }

# fetch NAME MAX downloads NAME of this platform's newest release into the release directory, refusing more than MAX bytes.
fetch() {
	curl -fsSL --max-filesize "$2" --max-time "$MAX_TIME" -o "$REL/$1" "$BASE/$TARGET/$1" ||
		die "could not download $1 from $BASE/$TARGET"
}

# check_signature refuses a SHA256SUMS that no release key signed in the release namespace.
check_signature() {
	printf '%s\n' "$SIGNERS" >"$WORK/signers"
	if ! _why=$(timeout 60 ssh-keygen -Y verify -f "$WORK/signers" -I "$NAMESPACE" -n "$NAMESPACE" -s "$REL/SHA256SUMS.sig" <"$REL/SHA256SUMS" 2>&1); then
		die "SHA256SUMS.sig is not a signature of SHA256SUMS in the namespace $NAMESPACE by a release key of this installer (ssh-keygen says: $(clip "$(printf '%s' "$_why" | head -n 1)"))"
	fi
}

# other_platform NAME succeeds when NAME is a binary of another platform than TARGET, or ends in another platform's name
# (release's otherPlatform).
other_platform() {
	case $1 in
	tlmaccess-apply-* | tlmaccess-syncd-* | tlmaccess-ca-*)
		case $1 in *-"$TARGET") ;; *) return 0 ;; esac
		;;
	esac
	for _t in linux-amd64 linux-arm64 freebsd-amd64; do
		if [ "$_t" != "$TARGET" ]; then
			case $1 in *-"$_t") return 0 ;; esac
		fi
	done
	return 1
}

# read_list checks every line of the verified SHA256SUMS and writes its names, 1 a line, to WORK/names. A line is 64
# lowercase hex digits, 2 spaces and a name of letters, digits and + . _ - that starts with neither a dot nor a hyphen
# (release's decodeLine), and the list ends in a newline.
read_list() {
	[ -s "$REL/SHA256SUMS" ] && [ -z "$(tail -c 1 -- "$REL/SHA256SUMS")" ] || die "SHA256SUMS is empty or does not end in a newline"
	: >"$WORK/names"
	while IFS= read -r _line; do
		_hash=${_line%%  *}
		_name=${_line#*  }
		case $_hash in *[!0-9a-f]*) _hash= ;; esac
		case $_name in '' | [._-]* | *[!A-Za-z0-9+._-]*) _name= ;; esac
		if [ "${#_hash}" -ne 64 ] || [ -z "$_name" ] || [ "$_line" != "$_hash  $_name" ]; then
			die "SHA256SUMS has a line that is not 64 lowercase hex digits, 2 spaces and a name: $(clip "$_line")"
		fi
		case $_name in
		SHA256SUMS | SHA256SUMS.sig | release.pub) die "SHA256SUMS lists $_name, which is the release's own file" ;;
		esac
		! other_platform "$_name" || die "SHA256SUMS lists $_name, which is for a platform other than $TARGET"
		printf '%s\n' "$_name" >>"$WORK/names"
	done <"$REL/SHA256SUMS"
	_twice=$(sort -- "$WORK/names" | uniq -d | head -n 1)
	[ -z "$_twice" ] || die "SHA256SUMS lists $_twice twice"
	# The files that the install needs (release's required, and VERSION): the binaries, the CA's on Linux only, and the 2
	# scripts.
	_needs="tlmaccess-apply-$TARGET tlmaccess-syncd-$TARGET install.sh uninstall.sh VERSION"
	case $TARGET in linux-*) _needs="$_needs tlmaccess-ca-$TARGET" ;; esac
	for _name in $_needs; do
		grep -qxF -- "$_name" "$WORK/names" || die "SHA256SUMS does not list $_name, which a release for $TARGET needs"
	done
}

# fetch_listed downloads every file that the list names and refuses one whose SHA-256 is not the listed one.
fetch_listed() {
	while IFS= read -r _line; do
		_want=${_line%%  *}
		_name=${_line#*  }
		fetch "$_name" "$MAX_FILE"
		_got=$("$HASH" "$REL/$_name")
		[ "$_got" = "$_want" ] || die "$_name has SHA-256 $(clip "$_got"), and SHA256SUMS lists $_want"
	done <"$REL/SHA256SUMS"
}

# version_key V prints the 3 numbers of a version vMAJOR.MINOR.PATCH, with no leading zero and at most 9 digits each, and
# fails on any other text.
version_key() {
	case $1 in v*) ;; *) return 1 ;; esac
	_rest=${1#v}
	# Exactly 2 dots, so that a short version has no number that the splits below would repeat.
	case $_rest in *.*.*.*) return 1 ;; *.*.*) ;; *) return 1 ;; esac
	_major=${_rest%%.*}
	_rest=${_rest#*.}
	_minor=${_rest%%.*}
	_patch=${_rest#*.}
	for _n in "$_major" "$_minor" "$_patch"; do
		case $_n in '' | *[!0-9]* | 0?*) return 1 ;; esac
		[ "${#_n}" -le 9 ] || return 1
	done
	printf '%s %s %s\n' "$_major" "$_minor" "$_patch"
}

# check_version refuses a release whose signed VERSION is below this installer's version. Every old release verifies under
# the same key, and the host that serves them chooses which one is the newest, so this floor is what stops an old one.
check_version() {
	RELEASE_VERSION=$(head -c 64 -- "$REL/VERSION")
	_have=$(version_key "$RELEASE_VERSION") || die "VERSION holds $(clip "$RELEASE_VERSION"), which is not a version vMAJOR.MINOR.PATCH"
	_floor=$(version_key "$INSTALLER_VERSION") || die "this installer's own version $INSTALLER_VERSION is not a version"
	set -- $_have $_floor
	if [ "$1" -lt "$4" ] || { [ "$1" -eq "$4" ] && { [ "$2" -lt "$5" ] || { [ "$2" -eq "$5" ] && [ "$3" -lt "$6" ]; }; }; }; then
		die "the newest release that $BASE serves is $RELEASE_VERSION, which is below this installer's $INSTALLER_VERSION, so it is refused"
	fi
}

check_args "$@"
find_target
WORK=$(mktemp -d)
REL=$WORK/release
mkdir -- "$REL"
fetch SHA256SUMS "$MAX_SUMS"
fetch SHA256SUMS.sig "$MAX_SIG"
check_signature
read_list
fetch_listed
check_version
say "verified the release $RELEASE_VERSION for $TARGET"

# Nothing above needs root, and everything below does.
[ "$(id -u)" -eq 0 ] || die "run it as root, with sudo"
printf '%s\n' "$RELEASE_PUB" >"$REL/release.pub"
sh "$REL/install.sh"
"$SBIN/tlmaccess-apply" join "$@"
