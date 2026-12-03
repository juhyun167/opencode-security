#!/usr/bin/env bash
# opencode-security installer.
#
#   1. checks opencode and Node.js
#   2. runs npm install in this directory (sandbox runtime patch, web UI build, browser download,
#      and on Linux the root steps; see scripts/postinstall.mjs)
#   3. links the plugin into opencode's global plugin directory
#   4. links the terminal wrapper ocsec into ~/.local/bin
#
# Safe to run again: every step skips or refreshes what is already there. opencode itself is not
# installed by this script.
#
# Environment:
#   NO_COLOR=1                        disable colored output
#   OPENCODE_CONFIG_DIR               opencode's configuration directory (default ~/.config/opencode)
#   OPENCODE_SECURITY_BIN_DIR         where ocsec is linked (default ~/.local/bin)
#   OPENCODE_SECURITY_SKIP_BROWSER=1  passed to npm install (no browser download)
#   OPENCODE_SECURITY_SKIP_SUDO=1     passed to npm install (print root steps instead of running them)
#   OPENCODE_SECURITY_AUTO_SUDO=1     passed to npm install (run root steps without asking)
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MIN_NODE="22.19.0"
OPENCODE_VERSION="2.3"
CONFIG_DIR="${OPENCODE_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/opencode}"
BIN_DIR="${OPENCODE_SECURITY_BIN_DIR:-$HOME/.local/bin}"

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
	BOLD=$'\033[1m' DIM=$'\033[2m' RED=$'\033[31m' GREEN=$'\033[32m' YELLOW=$'\033[33m' BLUE=$'\033[34m' RESET=$'\033[0m'
else
	BOLD="" DIM="" RED="" GREEN="" YELLOW="" BLUE="" RESET=""
fi

STEP=0
TOTAL=4
step() { STEP=$((STEP + 1)); printf '\n%s[%d/%d] %s%s\n' "$BLUE$BOLD" "$STEP" "$TOTAL" "$1" "$RESET"; }
info() { printf '%s\n' "$1"; }
ok() { printf '%sOK%s    %s\n' "$GREEN" "$RESET" "$1"; }
warn() { printf '%sWARN%s  %s\n' "$YELLOW" "$RESET" "$1" >&2; }
die() { printf '%sERROR%s %s\n' "$RED$BOLD" "$RESET" "$1" >&2; exit 1; }
run() {
	printf '%s$ %s%s\n' "$DIM" "$*" "$RESET"
	"$@"
}

trap 'die "installation failed (line $LINENO); fix the problem above and run ./install.sh again"' ERR

version_ge() { # version_ge <have> <need>
	[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]
}

# link <target> <link>: a symbolic link at <link>; anything else already there is left alone.
link() {
	if [ -L "$2" ]; then
		if [ "$(readlink "$2")" = "$1" ]; then
			ok "$2 already points to $1"
			return 0
		fi
		run ln -sfn "$1" "$2"
	elif [ -e "$2" ]; then
		warn "$2 exists and is not a symbolic link; it was left as it is"
		return 1
	else
		run mkdir -p "$(dirname "$2")"
		run ln -s "$1" "$2"
	fi
	ok "$2 -> $1"
}

printf '%sopencode-security installer%s\n' "$BOLD" "$RESET"
info "directory: $ROOT"

case "$(uname -s)" in
	Darwin) warn "opencode-security is verified on Linux only" ;;
	Linux) ;;
	*) die "unsupported operating system: $(uname -s)" ;;
esac
[ -f "$ROOT/package.json" ] || die "package.json not found next to install.sh"

# ---- 1. opencode and Node.js ------------------------------------------------------------------

step "Check opencode and Node.js"
command -v opencode >/dev/null 2>&1 || die "opencode is not installed or not on PATH; install opencode $OPENCODE_VERSION.x first (https://github.com/anomalyco/opencode)"
HAVE_OPENCODE=$(opencode --version 2>&1 | head -n1)
case "$HAVE_OPENCODE" in
	*"$OPENCODE_VERSION".*) ok "opencode $HAVE_OPENCODE" ;;
	*) warn "opencode-security is written for opencode $OPENCODE_VERSION.x; found: $HAVE_OPENCODE" ;;
esac
command -v node >/dev/null 2>&1 || die "Node.js $MIN_NODE or later is required (https://nodejs.org)"
command -v npm >/dev/null 2>&1 || die "npm is required"
NODE_VERSION=$(node -p 'process.versions.node')
version_ge "$NODE_VERSION" "$MIN_NODE" || die "Node.js $MIN_NODE or later is required (found $NODE_VERSION)"
ok "Node.js $NODE_VERSION"

# ---- 2. npm install ---------------------------------------------------------------------------

step "Install dependencies and build"
cd "$ROOT"
# npm install also runs scripts/postinstall.mjs: sandbox runtime patch, web UI build, browser
# download, and (Linux) the root steps, which ask for confirmation on the terminal before using sudo.
run npm install
[ -f "$ROOT/dist/web/manifest.json" ] || run npm run build
ok "dependencies installed; web UI built in dist/web"

# ---- 3. plugin --------------------------------------------------------------------------------

step "Link the plugin into opencode"
link "$ROOT" "$CONFIG_DIR/plugins/opencode-security" || die "remove $CONFIG_DIR/plugins/opencode-security, or add \"$ROOT\" to the plugins array of $CONFIG_DIR/opencode.json yourself"
info "check with: opencode plugin list"

# ---- 4. ocsec ---------------------------------------------------------------------------------

step "Link the terminal wrapper ocsec"
if link "$ROOT/bin/ocsec" "$BIN_DIR/ocsec"; then
	case ":$PATH:" in
		*":$BIN_DIR:"*) ;;
		*) warn "$BIN_DIR is not on PATH; add it, or run $ROOT/bin/ocsec directly" ;;
	esac
else
	warn "ocsec was not linked; run $ROOT/bin/ocsec directly"
fi

printf '\n%sDone.%s In the directory to review, run %socsec review "<request>"%s, or %s/security-review <request>%s in opencode.\n' "$GREEN$BOLD" "$RESET" "$BOLD" "$RESET" "$BOLD" "$RESET"
