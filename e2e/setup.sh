#!/bin/sh
# Prepare a working directory for an end-to-end check: the notes target with the plugin linked in.
#   e2e/setup.sh <dir> [port]     starts the target on 127.0.0.1:<port> (default 8791) and <port>+1 (out of scope)
set -e
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=${1:?usage: setup.sh <dir> [port]}
port=${2:-8791}
rm -rf "$dir"
mkdir -p "$dir/.opencode/plugins"
cp "$root/e2e/notes-app/app.js" "$dir/app.js"
# A plugin linked for every directory (~/.config/opencode/plugins) is loaded already; a second link would fail as a duplicate.
global="${XDG_CONFIG_HOME:-$HOME/.config}/opencode/plugins/opencode-security"
[ -e "$global" ] || ln -s "$root" "$dir/.opencode/plugins/opencode-security"
for p in "$port" $((port + 1)); do
  pkill -f "app.js $p\$" 2>/dev/null || true
  (cd "$dir" && nohup node app.js "$p" >/dev/null 2>&1 &)
done
sleep 1
echo "$dir ready; target on 127.0.0.1:$port"
