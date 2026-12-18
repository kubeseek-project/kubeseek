#!/bin/sh
# Install KubeSeek on Linux or macOS: download the release archive for this
# computer, check it against the release's checksums.txt, unpack it into one
# folder and put that folder on PATH. Run it again to update.
#
#   curl -fsSL https://raw.githubusercontent.com/kubeseek-project/kubeseek/main/install.sh | sh
#
# Environment:
#   KUBESEEK_VERSION         version to install, e.g. 1.2.2 (default: the latest release)
#   KUBESEEK_INSTALL_DIR     folder to install into (default: $HOME/.local/kubeseek)
#   KUBESEEK_NO_MODIFY_PATH  set to 1 to leave the shell startup files alone
#
# Windows: install.ps1 in the same repository.
set -eu

repo=kubeseek-project/kubeseek
dir=${KUBESEEK_INSTALL_DIR:-${HOME:?HOME is not set}/.local/kubeseek}
marker='# added by the KubeSeek installer'

say() { printf 'kubeseek-install: %s\n' "$*"; }
die() {
	printf 'kubeseek-install: error: %s\n' "$*" >&2
	exit 1
}

if command -v curl >/dev/null 2>&1; then
	get() { curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
	get() { wget -q -O "$2" "$1"; }
else
	die "curl or wget is needed"
fi

case $(uname -s) in
Linux) os=linux ;;
Darwin) os=darwin ;;
*) die "this script is for Linux and macOS; on Windows use install.ps1" ;;
esac

case $(uname -m) in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "no release for CPU $(uname -m) (amd64 and arm64 only)" ;;
esac
# A shell under Rosetta reports x86_64 on Apple silicon: take the native build.
if [ "$os" = darwin ] && [ "$arch" = amd64 ] &&
	[ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" = 1 ]; then
	arch=arm64
fi

# Replace an earlier install, but never a folder that is not one.
case $dir in
'' | / | "$HOME" | "$HOME/") die "refusing to install into '$dir'" ;;
esac
if [ -e "$dir" ] && [ ! -e "$dir/kubeseek" ] && [ -n "$(ls -A "$dir" 2>/dev/null)" ]; then
	die "$dir exists and is not a KubeSeek install; set KUBESEEK_INSTALL_DIR"
fi

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t kubeseek)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

version=${KUBESEEK_VERSION:-}
if [ -z "$version" ]; then
	get "https://api.github.com/repos/$repo/releases/latest" "$tmp/latest.json" ||
		die "could not ask GitHub for the latest release; set KUBESEEK_VERSION"
	version=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp/latest.json" | head -n 1)
fi
version=${version#v}
case $version in
'' | *[!0-9A-Za-z.-]*) die "not a release version: '$version'" ;;
esac

base="kubeseek_${version}_${os}_${arch}"
url="https://github.com/$repo/releases/download/v$version"
say "downloading $base.tar.gz"
get "$url/$base.tar.gz" "$tmp/$base.tar.gz" || die "could not download $url/$base.tar.gz"
get "$url/checksums.txt" "$tmp/checksums.txt" || die "could not download $url/checksums.txt"

want=$(awk -v f="$base.tar.gz" '$2 == f { print $1 }' "$tmp/checksums.txt")
[ -n "$want" ] || die "checksums.txt has no line for $base.tar.gz"
if command -v sha256sum >/dev/null 2>&1; then
	got=$(sha256sum "$tmp/$base.tar.gz" | awk '{ print $1 }')
elif command -v shasum >/dev/null 2>&1; then
	got=$(shasum -a 256 "$tmp/$base.tar.gz" | awk '{ print $1 }')
elif command -v openssl >/dev/null 2>&1; then
	got=$(openssl dgst -sha256 -r "$tmp/$base.tar.gz" | awk '{ print $1 }')
else
	die "sha256sum, shasum or openssl is needed to check the download"
fi
[ "$got" = "$want" ] || die "checksum mismatch for $base.tar.gz (got $got, want $want)"
say "checksum OK"

mkdir "$tmp/x"
tar -xzf "$tmp/$base.tar.gz" -C "$tmp/x"
src="$tmp/x/$base"
[ -x "$src/kubeseek" ] || die "the archive has no $base/kubeseek"

rm -rf "$dir"
mkdir -p "$(dirname "$dir")"
mv "$src" "$dir"
if [ "$os" = darwin ]; then
	xattr -dr com.apple.quarantine "$dir" 2>/dev/null || true
fi
say "installed $("$dir/kubeseek" version 2>/dev/null || echo "v$version") in $dir"

on_path=no
case ":$PATH:" in
*":$dir:"*) on_path=yes ;;
esac

if [ "$on_path" = no ] && [ "${KUBESEEK_NO_MODIFY_PATH:-}" != 1 ]; then
	case $dir in
	*[\"\$\`\\]*) rc= ;;
	*)
		case $(basename "${SHELL:-sh}") in
		zsh) rc="${ZDOTDIR:-$HOME}/.zshrc" ;;
		bash) if [ "$os" = darwin ]; then rc="$HOME/.bash_profile"; else rc="$HOME/.bashrc"; fi ;;
		fish) rc= ;;
		*) rc="$HOME/.profile" ;;
		esac
		;;
	esac
	if [ -n "$rc" ]; then
		if ! grep -qsF "$dir" "$rc"; then
			printf '\n%s\nexport PATH="%s:$PATH"\n' "$marker" "$dir" >>"$rc"
			say "added $dir to PATH in $rc"
		fi
	else
		say "add $dir to PATH yourself (fish: fish_add_path $dir)"
	fi
fi

if [ "$on_path" = no ]; then
	say "open a new terminal, or run this one first:"
	printf '\n  export PATH="%s:$PATH"\n\n' "$dir"
fi
say "then run: kubeseek"
