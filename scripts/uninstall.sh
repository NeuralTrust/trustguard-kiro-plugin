#!/bin/bash
# Remove TrustGuard hooks from a Kiro workspace.
# usage: scripts/uninstall.sh [WORKSPACE] [--all]
#   --all also removes the hook runtime (~/.trustguard/kiro/) and logs
#   (~/.trustguard/logs/kiro/). The key file ~/.trustguard/kiro.json is never
#   deleted; remove it by hand if you want to.
set -eu
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORKSPACE="$PWD"; ALL=0
for a in "$@"; do
  case "$a" in
    --all) ALL=1 ;;
    *) WORKSPACE="$a" ;;
  esac
done
python3 "$REPO/scripts/install-hooks.py" uninstall "$WORKSPACE"
if [ "$ALL" = 1 ]; then
  DEST="${TRUSTGUARD_KIRO_HOME:-$HOME/.trustguard/kiro}"
  LOGS="${TRUSTGUARD_KIRO_LOG_DIR:-$HOME/.trustguard/logs/kiro}"
  rm -rf "$DEST" "$LOGS"
  echo "removed $DEST and $LOGS"
fi
echo "Reload the Kiro window (Developer: Reload Window) to unload the hooks."
