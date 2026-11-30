#!/bin/bash
# Install TrustGuard for Kiro.
#   1. copies the hook runtime to ~/.trustguard/kiro/ (TRUSTGUARD_KIRO_HOME)
#   2. writes trustguard-*.json into <workspace>/.kiro/hooks/ with absolute paths
# usage: scripts/install.sh [WORKSPACE]   (default: current directory)
set -eu
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORKSPACE="${1:-$PWD}"
DEST="${TRUSTGUARD_KIRO_HOME:-$HOME/.trustguard/kiro}"
command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "curl is required" >&2; exit 1; }
[ -d "$WORKSPACE" ] || { echo "workspace not found: $WORKSPACE" >&2; exit 1; }

mkdir -p "$DEST"
cp "$REPO/trustguard/trustguard-hook.sh" "$REPO/trustguard/trustguard_hook.py" "$DEST/"
chmod 0755 "$DEST/trustguard-hook.sh" "$DEST/trustguard_hook.py"
echo "installed hook runtime in $DEST"
python3 "$REPO/scripts/install-hooks.py" install "$REPO/trustguard/hooks" "$DEST/trustguard-hook.sh" "$WORKSPACE"

CFG="${TRUSTGUARD_KIRO_CONFIG:-$HOME/.trustguard/kiro.json}"
echo
[ -f "$CFG" ] || echo "No config at $CFG yet: run scripts/setup-key.sh (or make setup-key)."
echo "Next: open the workspace in Kiro, trust it, then run 'Developer: Reload Window'."
