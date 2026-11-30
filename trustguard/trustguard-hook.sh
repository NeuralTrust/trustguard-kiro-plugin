#!/bin/bash
# TrustGuard for Kiro: a single Kiro agent-hook command that evaluates the hook
# event with TrustGuard POST /v1/evaluate. Wired by scripts/install.sh into
# <workspace>/.kiro/hooks/trustguard-*.json as:
#   bash '<install dir>/trustguard-hook.sh' <prompt|pre-tool|post-tool>
# Needs: bash (3.2 ok), curl, python3. Config: ~/.trustguard/kiro.json
# (override path with TRUSTGUARD_KIRO_CONFIG). Logs: ~/.trustguard/logs/kiro/
# (only blocks/errors unless "debug": true).
set -u
LABEL="${1:-hook}"
HOOK_DIR="$(cd "$(dirname "$0")" && pwd)"
LIB="$HOOK_DIR/trustguard_hook.py"
CFG="${TRUSTGUARD_KIRO_CONFIG:-$HOME/.trustguard/kiro.json}"
LOG_DIR="${TRUSTGUARD_KIRO_LOG_DIR:-$HOME/.trustguard/logs/kiro}"

# Fail mode must be decidable even when python3 is missing: crude fallback.
fail_mode_raw() {
  if [ -n "${TRUSTGUARD_FAIL_MODE:-}" ]; then
    [ "$TRUSTGUARD_FAIL_MODE" = "closed" ] && echo closed || echo open
    return
  fi
  if command -v python3 >/dev/null 2>&1 && [ -f "$LIB" ]; then
    python3 "$LIB" failmode 2>/dev/null && return
  fi
  if [ -f "$CFG" ] && tr -d ' \n\t' < "$CFG" | grep -q '"fail_mode":"closed"'; then echo closed; else echo open; fi
}
emergency() {
  # $1 = reason. Used only when the hook itself cannot run.
  local fm
  fm="$(fail_mode_raw)"
  mkdir -p "$LOG_DIR" 2>/dev/null && chmod 700 "$LOG_DIR" 2>/dev/null
  printf '{"ts":"%s","label":"%s","decision":"hook-error","error":"%s","fail_mode":"%s"}\n' \
    "$(date +%Y-%m-%dT%H:%M:%S%z)" "$LABEL" "$1" "$fm" >> "$LOG_DIR/calls.jsonl" 2>/dev/null
  if [ "$fm" = "closed" ]; then
    echo "TrustGuard hook could not run and fail_mode is closed; action denied. ($1)" >&2
    exit 2
  fi
  exit 0
}

command -v python3 >/dev/null 2>&1 || emergency "python3 not found"
command -v curl >/dev/null 2>&1 || emergency "curl not found"
[ -f "$LIB" ] || emergency "trustguard_hook.py not found next to trustguard-hook.sh"

WD="$(mktemp -d "${TMPDIR:-/tmp}/trustguard-kiro.XXXXXX")" || emergency "mktemp failed"
chmod 700 "$WD"
trap 'rm -rf "$WD"' EXIT

# Read STDIN (Kiro writes and closes it); never hang if it stays open.
if [ -t 0 ]; then
  : > "$WD/stdin.json"
else
  STDIN_RAW=""
  line=""
  while :; do
    if IFS= read -r -t 5 line; then
      STDIN_RAW="${STDIN_RAW}${line}
"
      line=""
    else
      STDIN_RAW="${STDIN_RAW}${line}"
      break
    fi
  done
  printf '%s' "$STDIN_RAW" > "$WD/stdin.json"
fi

STEP="$(python3 "$LIB" build "$WD" "$LABEL" 2>"$WD/py.err")" || emergency "build step crashed: $(head -c 200 "$WD/py.err" | tr '\n"' '  ')"

if [ "$STEP" = "CALL" ]; then
  URL="$(cat "$WD/url.txt")"
  TMO="$(cat "$WD/timeout.txt")"
  # The Authorization header comes from a 0600 file (-H @file) so the key never shows in `ps`.
  curl -sS -X POST "$URL" -H @"$WD/headers.txt" --data-binary @"$WD/req.json" \
       --connect-timeout "$TMO" --max-time "$TMO" \
       -o "$WD/resp.body" -w '%{http_code} %{time_total}' > "$WD/curl.info" 2> "$WD/curl.err"
  echo "$?" > "$WD/curl.rc"
  rm -f "$WD/headers.txt"
  python3 "$LIB" decide "$WD" 2>"$WD/py.err" || emergency "decide step crashed: $(head -c 200 "$WD/py.err" | tr '\n"' '  ')"
elif [ "$STEP" != "DONE" ]; then
  emergency "unexpected build output"
fi

[ -s "$WD/out.txt" ] && cat "$WD/out.txt"
[ -s "$WD/err.txt" ] && cat "$WD/err.txt" >&2
CODE="$(cat "$WD/code.txt" 2>/dev/null || echo x)"
case "$CODE" in
  0|2) exit "$CODE" ;;
  *) emergency "no exit code produced" ;;
esac
