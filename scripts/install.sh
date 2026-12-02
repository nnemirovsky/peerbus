#!/bin/sh
# peerbus install script: downloads the release binary of the plugin's own
# version for this OS and arch, verifies it against the release's
# checksums.txt and installs it as <dir>/peerbus. Run by the setup skill and
# by hand; never uses sudo and never writes outside the install directory.
#
#   sh scripts/install.sh [--version X.Y.Z] [--dir DIR] [--base-url URL]
#
# Exit codes: 0 installed, 1 failed, 2 usage.
set -eu

die() {
	printf 'peerbus install: %s\n' "$*" >&2
	exit 1
}

usage() {
	printf 'peerbus install: %s\n' "$*" >&2
	exit 2
}

V=
dir=${PEERBUS_INSTALL_DIR:-}
base=https://github.com/nnemirovsky/peerbus/releases/download
have_version=
while [ $# -gt 0 ]; do
	case $1 in
	--version | --dir | --base-url)
		[ $# -ge 2 ] || usage "$1 needs a value"
		case $1 in
		--version)
			V=$2
			have_version=1
			;;
		--dir) dir=$2 ;;
		--base-url) base=$2 ;;
		esac
		shift 2
		;;
	*) usage "unknown argument: $1 (usage: install.sh [--version X.Y.Z] [--dir DIR] [--base-url URL])" ;;
	esac
done

# 1. the version: the plugin's own unless given, and nothing but three numbers
if [ -z "$have_version" ]; then
	root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P) || usage "cannot find the plugin root"
	V=$(sed -n 's/^  "version": "\([^"]*\)",$/\1/p' "$root/.claude-plugin/plugin.json" 2>/dev/null | sed -n 1p) || V=
fi
case $V in
"" | 0.0.0-dev)
	usage "a development checkout has no release: build with \`make build\` and set PEERBUS_BIN"
	;;
esac
valid=1
case $V in
*[!0-9.]* | .* | *. | *..*) valid= ;;
*)
	oldifs=$IFS
	IFS=.
	set -f
	# shellcheck disable=SC2086
	set -- $V
	set +f
	IFS=$oldifs
	[ $# -eq 3 ] || valid=
	;;
esac
[ -n "$valid" ] || usage "version must look like 1.2.3, got: $V"

# 2. the base URL: https, or http only for the loopback
base=${base%/}
case $base in
https://*) proto_args="--proto =https --proto-redir =https" ;;
http://*)
	authority=${base#http://}
	authority=${authority%%/*}
	case $authority in
	*@*) usage "a base URL with credentials is refused" ;;
	esac
	case $authority in
	127.0.0.1 | 127.0.0.1:* | localhost | localhost:* | "[::1]" | "[::1]":*) proto_args= ;;
	*) usage "http is accepted for 127.0.0.1, [::1] and localhost only; use https" ;;
	esac
	;;
*) usage "the base URL must start with https://" ;;
esac

# 3. OS and arch
case $(uname -s) in
Linux) os=linux ;;
Darwin) os=darwin ;;
*) die "no release binary for this OS: on windows follow the windows steps of the README" ;;
esac
case $(uname -m) in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "no release binary for this CPU: $(uname -m)" ;;
esac
asset=peerbus_${os}_${arch}

# 4. tools
command -v curl >/dev/null 2>&1 || die "curl is required and was not found"
if command -v sha256sum >/dev/null 2>&1; then
	sumcmd="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
	sumcmd="shasum -a 256"
else
	die "sha256sum or shasum is required and neither was found"
fi

fetch() {
	# shellcheck disable=SC2086
	curl -fsSL $proto_args -o "$2" "$1"
}

# 5. a scratch directory inside the target, removed on every exit
if [ -z "$dir" ]; then
	[ -n "${HOME:-}" ] || die "HOME is not set: pass --dir"
	dir=$HOME/.local/bin
fi
mkdir -p "$dir" || die "cannot create $dir"
tmp=$(mktemp -d "$dir/.peerbus-install.XXXXXX") || die "cannot create a scratch directory in $dir"
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# 6. the expected sum
fetch "$base/v$V/checksums.txt" "$tmp/checksums.txt" || die "release v$V has no checksums.txt (not published yet?)"
entries=$(awk -v a="$asset" '$2 == a { print $1 }' "$tmp/checksums.txt")
[ -n "$entries" ] || die "checksums.txt of v$V has no entry for $asset"
[ "$(printf '%s\n' "$entries" | wc -l | tr -d ' ')" = 1 ] || die "checksums.txt of v$V has more than one entry for $asset"
want=$(printf '%s' "$entries" | tr 'A-F' 'a-f')

# 7. the download, checked before it runs
fetch "$base/v$V/$asset" "$tmp/$asset" || die "cannot download $asset of v$V"
# shellcheck disable=SC2086
got=$($sumcmd "$tmp/$asset" | awk '{ print $1 }' | tr 'A-F' 'a-f')
[ "$got" = "$want" ] || die "checksum mismatch for $asset: refusing to install"

# 8. it must be the version asked for
chmod 0755 "$tmp/$asset"
reported=$("$tmp/$asset" --version 2>/dev/null) || reported=
[ "$reported" = "peerbus $V" ] || die "the downloaded binary does not report peerbus $V: refusing to install"

# 9. same directory, so the replacement is atomic
mv -f "$tmp/$asset" "$dir/peerbus" || die "cannot install into $dir"
printf 'installed peerbus %s to %s/peerbus\n' "$V" "$dir"

first=$(command -v peerbus 2>/dev/null || true)
if [ -n "$first" ] && [ "$first" != "$dir/peerbus" ]; then
	printf 'a shell runs %s first; the plugin uses %s/peerbus\n' "$first" "$dir"
fi
case ":${PATH:-}:" in
*":$dir:"*) ;;
*) printf '%s is not on PATH: add it there so a shell finds peerbus\n' "$dir" ;;
esac
