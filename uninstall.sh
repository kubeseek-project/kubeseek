#!/bin/sh
# Remove KubeSeek from this Linux or macOS computer: what install.sh put
# here (the install folder and its PATH line in the shell startup files) and
# what kubeseek keeps for itself (its settings and the MCP cache). Scan
# results (kubeseek-results folders) and the data of kubeseek serve
# (kubeseek-server-data folders) stay where they were made.
#
#   curl -fsSL https://raw.githubusercontent.com/kubeseek-project/kubeseek/main/uninstall.sh | sh
#
# This touches nothing in a cluster. To remove what kubeseek install put in
# a cluster, run kubeseek uninstall before this script.
#
# Environment:
#   KUBESEEK_INSTALL_DIR  the folder KubeSeek was installed into (default: $HOME/.local/kubeseek)
#   KUBESEEK_CONFIG_DIR   kubeseek's settings folder, when it was set for kubeseek
#
# Windows: uninstall.ps1 in the same repository.
set -eu

dir=${KUBESEEK_INSTALL_DIR:-${HOME:?HOME is not set}/.local/kubeseek}
marker='# added by the KubeSeek installer'

say() { printf 'kubeseek-uninstall: %s\n' "$*"; }
die() {
	printf 'kubeseek-uninstall: error: %s\n' "$*" >&2
	exit 1
}

case $(uname -s) in
Linux) os=linux ;;
Darwin) os=darwin ;;
*) die "this script is for Linux and macOS; on Windows use uninstall.ps1" ;;
esac

# The install folder, but never a folder that is not one.
case $dir in
'' | / | "$HOME" | "$HOME/") die "refusing to remove '$dir'" ;;
esac
if [ -e "$dir" ]; then
	if [ ! -e "$dir/kubeseek" ] && [ -n "$(ls -A "$dir" 2>/dev/null)" ]; then
		die "$dir is not a KubeSeek install; set KUBESEEK_INSTALL_DIR"
	fi
	rm -rf "$dir"
	say "removed $dir"
else
	say "no install in $dir"
fi

# The PATH line install.sh added: its marker, the export line after it and
# the blank line before it. The file is rewritten in place, so its owner,
# mode and links stay; the old one is kept beside it.
for rc in "$HOME/.bashrc" "$HOME/.bash_profile" "${ZDOTDIR:-$HOME}/.zshrc" "$HOME/.profile"; do
	[ -f "$rc" ] && grep -qxF "$marker" "$rc" || continue
	cp -p "$rc" "$rc.kubeseek-bak"
	awk -v m="$marker" '
		skip { skip = 0; if ($0 ~ /^export PATH=".*:\$PATH"$/) next }
		$0 == m { held = 0; skip = 1; next }
		held { print ""; held = 0 }
		$0 == "" { held = 1; next }
		{ print }
		END { if (held) print "" }
	' "$rc.kubeseek-bak" >"$rc"
	say "removed the PATH line from $rc (the old file is $rc.kubeseek-bak)"
done

# kubeseek's own folders: settings (with the notes of a running kubeseek
# serve), then the MCP cache.
if [ "$os" = darwin ]; then
	conf="$HOME/Library/Application Support/kubeseek"
	cache="$HOME/Library/Caches/kubeseek"
else
	case ${XDG_CONFIG_HOME:-} in /*) conf="$XDG_CONFIG_HOME/kubeseek" ;; *) conf="$HOME/.config/kubeseek" ;; esac
	case ${XDG_CACHE_HOME:-} in /*) cache="$XDG_CACHE_HOME/kubeseek" ;; *) cache="$HOME/.cache/kubeseek" ;; esac
fi
for d in "$conf" "$cache"; do
	if [ -e "$d" ]; then
		rm -rf "$d"
		say "removed $d"
	fi
done
if [ -n "${KUBESEEK_CONFIG_DIR:-}" ] && [ -e "$KUBESEEK_CONFIG_DIR" ]; then
	say "KUBESEEK_CONFIG_DIR is $KUBESEEK_CONFIG_DIR: remove it yourself if it holds nothing else"
fi

# Another kubeseek (copied by hand, or from a package manager) is not this
# script's to remove.
PATH=$(printf '%s' "$PATH" | tr ':' '\n' | grep -vxF "$dir" | paste -sd: -)
if other=$(command -v kubeseek 2>/dev/null); then
	say "another kubeseek is still on PATH: $other (not installed by install.sh; remove it yourself)"
fi
say "scan results (kubeseek-results) and dashboard data (kubeseek-server-data) were left in the folders where kubeseek ran"
say "open a new terminal: this one may still have $dir on PATH"
