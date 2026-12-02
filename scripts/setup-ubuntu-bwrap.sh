#!/bin/sh
# opencode-security: enable the Linux review sandbox on Ubuntu 24.04+ (and other AppArmor systems that
# restrict unprivileged user namespaces).
#
# Ubuntu confines /usr/bin/bwrap with the bwrap-userns-restrict profile, which strips capabilities
# from everything bubblewrap starts. The sandbox's seccomp helper needs to create one nested user
# namespace, so every sandboxed command fails there. Changing the kernel.apparmor_restrict_unprivileged_userns
# sysctl does not help while that profile is attached.
#
# This script installs a copy of bubblewrap at /usr/local/lib/opencode-security/bwrap with its own AppArmor
# profile that allows user namespaces. Nothing else changes: /usr/bin/bwrap, the sysctl, and other
# programs keep their restrictions. opencode-security uses the copy automatically when it exists
# (setting: sandboxBwrapPath).
#
# Re-run it after a bubblewrap package update so the copy gets the update too.
# Remove: sudo rm /usr/local/lib/opencode-security/bwrap /etc/apparmor.d/opencode-security-bwrap && sudo apparmor_parser -R opencode-security-bwrap
set -eu

if [ "$(id -u)" -ne 0 ]; then
	echo "run with sudo: sudo sh $0" >&2
	exit 1
fi
SRC=$(command -v bwrap || true)
if [ -z "$SRC" ]; then
	echo "bubblewrap is not installed (apt-get install bubblewrap socat ripgrep)" >&2
	exit 1
fi
if ! command -v apparmor_parser >/dev/null 2>&1; then
	echo "apparmor_parser not found; this system does not need this script (or does not use AppArmor)" >&2
	exit 1
fi

DEST=/usr/local/lib/opencode-security/bwrap
PROFILE=/etc/apparmor.d/opencode-security-bwrap
install -d -m 0755 /usr/local/lib/opencode-security
install -m 0755 "$SRC" "$DEST"
cat >"$PROFILE" <<EOF
abi <abi/4.0>,
include <tunables/global>

# opencode-security review sandbox: this bubblewrap copy (and the seccomp helper it starts) may create
# user namespaces. Installed by opencode-security scripts/setup-ubuntu-bwrap.sh.
profile opencode-security-bwrap $DEST flags=(unconfined) {
  userns,
  include if exists <local/opencode-security-bwrap>
}
EOF
apparmor_parser -r "$PROFILE"
echo "installed $DEST ($("$DEST" --version)) with AppArmor profile opencode-security-bwrap"
