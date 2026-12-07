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

# need N FLAG: a flag with N arguments left, itself included, has its value
need() {
	[ "$1" -ge 2 ] || usage "$2 needs a value"
}

version=
dir=${PEERBUS_INSTALL_DIR:-}
base=https://github.com/nnemirovsky/peerbus/releases/download
while [ $# -gt 0 ]; do
	case $1 in
	--version) need $# "$1" && version=$2 ;;
	--dir) need $# "$1" && dir=$2 ;;
	--base-url) need $# "$1" && base=$2 ;;
	*) usage "unknown argument: $1 (usage: install.sh [--version X.Y.Z] [--dir DIR] [--base-url URL])" ;;
	esac
	shift 2
done

# is_abs tells whether $1 is an absolute path: /..., and under the sh of Git
# for Windows, MSYS2 or Cygwin also C:\... or C:/... (a drive letter) and
# \\server\share\... (UNC), which that sh takes as written; anywhere else those
# name a file of the current directory
is_abs() {
	case $1 in
	/*) return 0 ;;
	[A-Za-z]:[\\/]* | [\\/][\\/]*)
		case $(uname -s 2>/dev/null) in
		MINGW* | MSYS* | CYGWIN*) return 0 ;;
		esac
		;;
	esac
	return 1
}

# manifest_version prints the version that the version line of the
# plugin.json at $1 holds, and nothing when it has no such line
manifest_version() {
	sed -n 's/^  "version": "\([^"]*\)",$/\1/p' "$1" 2>/dev/null | sed -n 1p
}

# installed prints the first peerbus binary of the plugin's install
# directories, PEERBUS_INSTALL_DIR and then ~/.local/bin, and fails when
# neither holds one
installed() {
	for installed_dir in "${PEERBUS_INSTALL_DIR:-}" "${HOME:+$HOME/.local/bin}"; do
		[ -n "$installed_dir" ] || continue
		for installed_exe in peerbus peerbus.exe; do
			if [ -f "$installed_dir/$installed_exe" ] && [ -x "$installed_dir/$installed_exe" ]; then
				printf '%s\n' "$installed_dir/$installed_exe"
				return 0
			fi
		done
	done
	return 1
}

# on_path prints the first peerbus binary of an absolute PATH entry. A
# relative entry names a file of the directory the launcher runs in, and the
# `command -v` of some shells (bash, the sh of macOS) reports such a binary
# with an absolute path, so PATH is walked here and not asked.
on_path() {
	on_path_rest=${PATH:-}
	while [ -n "$on_path_rest" ]; do
		on_path_dir=${on_path_rest%%:*}
		case $on_path_rest in
		*:*) on_path_rest=${on_path_rest#*:} ;;
		*) on_path_rest= ;;
		esac
		is_abs "$on_path_dir" || continue
		for on_path_exe in peerbus peerbus.exe; do
			if [ -f "$on_path_dir/$on_path_exe" ] && [ -x "$on_path_dir/$on_path_exe" ]; then
				printf '%s\n' "$on_path_dir/$on_path_exe"
				return 0
			fi
		done
	done
	return 1
}

# the plugin's launcher refuses a relative PEERBUS_INSTALL_DIR, so it is
# refused here too, whether or not --dir is given
[ -z "${PEERBUS_INSTALL_DIR:-}" ] || is_abs "$PEERBUS_INSTALL_DIR" ||
	usage "PEERBUS_INSTALL_DIR=$PEERBUS_INSTALL_DIR is not an absolute path: set the absolute path of the directory or unset it"

# 1. the version: the plugin's own unless given, and nothing but three numbers
if [ -z "$version" ]; then
	root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P) || usage "cannot find the plugin root"
	version=$(manifest_version "$root/.claude-plugin/plugin.json") || version=
fi
# three numbers: two dots, nothing but digits between them, no part empty
shaped=
case $version in
*.*.*) shaped=1 ;;
esac
case $version in
"" | 0.0.0-dev)
	usage "a development checkout has no release: build with \`make build\` and set PEERBUS_BIN to the absolute path of bin/peerbus"
	;;
*[!0-9.]* | .* | *. | *..* | *.*.*.*) shaped= ;;
esac
[ -n "$shaped" ] || usage "version must look like 1.2.3, got: $version"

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

# abs PATH: PATH made absolute without resolving symlinks, the way a PATH
# entry or PEERBUS_INSTALL_DIR names a directory; empty when its directory
# does not exist
abs() {
	absdir=$(CDPATH= cd -- "$(dirname -- "$1")" 2>/dev/null && pwd) || return 0
	printf '%s/%s\n' "${absdir%/}" "${1##*/}"
}

# 5. the absolute target, and a scratch directory inside it removed on every
# exit; a signal ends the run, so no later step reports a misleading failure
if [ -z "$dir" ]; then
	[ -n "${HOME:-}" ] || die "HOME is not set: pass --dir"
	dir=$HOME/.local/bin
fi
mkdir -p "$dir" || die "cannot create $dir"
dir=$(CDPATH= cd -- "$dir" && pwd) || die "cannot enter $dir"
dir=${dir%/}
tmp=$(mktemp -d "$dir/.peerbus-install.XXXXXX") || die "cannot create a scratch directory in $dir"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

# 6. the expected sum
fetch "$base/v$version/checksums.txt" "$tmp/checksums.txt" || die "release v$version has no checksums.txt (not published yet?)"
entries=$(awk -v a="$asset" '$2 == a { print $1 }' "$tmp/checksums.txt")
[ -n "$entries" ] || die "checksums.txt of v$version has no entry for $asset"
[ "$(printf '%s\n' "$entries" | wc -l | tr -d ' ')" = 1 ] || die "checksums.txt of v$version has more than one entry for $asset"
want=$(printf '%s' "$entries" | tr 'A-F' 'a-f')

# 7. the download, checked before it runs
fetch "$base/v$version/$asset" "$tmp/$asset" || die "cannot download $asset of v$version"
# shellcheck disable=SC2086
got=$($sumcmd "$tmp/$asset" | awk '{ print $1 }' | tr 'A-F' 'a-f')
[ "$got" = "$want" ] || die "checksum mismatch for $asset: refusing to install"

# 8. it must be the version asked for
chmod 0755 "$tmp/$asset"
# the probe gets no stdin, as the launcher's: a binary that read it would
# wait on a terminal or an open pipe
reported=$("$tmp/$asset" --version </dev/null 2>/dev/null) || reported=
[ "$reported" = "peerbus $version" ] || die "the downloaded binary does not report peerbus $version: refusing to install"

# 9. same directory, so the replacement is atomic. mv puts the file inside a
# directory of that name, or inside the directory a symlink of that name
# points to, and succeeds, so anything there that is not a regular file (or a
# symlink to one, or a dangling one, which mv replaces) is refused before it
# runs; what the name holds after it is checked like the download
if [ -e "$dir/peerbus" ] && [ ! -f "$dir/peerbus" ]; then
	die "$dir/peerbus exists and is not a regular file (a directory?): remove it or pass another --dir"
fi
mv -f "$tmp/$asset" "$dir/peerbus" || die "cannot install into $dir"
if [ -L "$dir/peerbus" ] || [ ! -f "$dir/peerbus" ] || [ ! -x "$dir/peerbus" ]; then
	die "$dir/peerbus is not an executable regular file after the move: the install failed"
fi
reported=$("$dir/peerbus" --version </dev/null 2>/dev/null) || reported=
[ "$reported" = "peerbus $version" ] || die "$dir/peerbus does not report peerbus $version after the move: the install failed"
printf 'installed peerbus %s to %s/peerbus\n' "$version" "$dir"

# 10. which binary the plugin's launcher runs: PEERBUS_BIN, else the first of
# its install directories that holds one (this environment's, which should be
# the one Claude Code is launched from), else PATH
target=$dir/peerbus
first=$(command -v peerbus 2>/dev/null) || first=
[ -z "$first" ] || first=$(abs "$first")
plugin=
if [ -n "${PEERBUS_BIN:-}" ]; then
	if is_abs "$PEERBUS_BIN"; then
		plugin=$(abs "$PEERBUS_BIN")
		[ "$plugin" = "$target" ] ||
			printf 'PEERBUS_BIN is set: the plugin runs %s, not %s\n' "$PEERBUS_BIN" "$target"
	else
		printf 'PEERBUS_BIN=%s is not an absolute path, which the plugin refuses: set PEERBUS_BIN=%s or unset it where Claude Code is launched\n' "$PEERBUS_BIN" "$target"
	fi
else
	if found=$(installed) || found=$(on_path); then
		plugin=$(abs "$found")
	fi
	if [ -z "$plugin" ]; then
		printf 'the plugin does not look in %s: set PEERBUS_INSTALL_DIR=%s (or PEERBUS_BIN=%s) where Claude Code is launched\n' "$dir" "$dir" "$target"
	elif [ -n "$plugin" ] && [ "$plugin" != "$target" ]; then
		printf 'the plugin runs %s first, not %s: set PEERBUS_INSTALL_DIR=%s where Claude Code is launched\n' "$plugin" "$target" "$dir"
	fi
fi

# and a shell's
if [ -z "$first" ]; then
	printf '%s is not on PATH: add it there so a shell finds peerbus\n' "$dir"
elif [ "$first" != "$target" ]; then
	printf 'a shell runs %s first, not %s\n' "$first" "$target"
fi
