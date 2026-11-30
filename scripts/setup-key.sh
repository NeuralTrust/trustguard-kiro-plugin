#!/bin/bash
# Writes ~/.trustguard/kiro.json (chmod 600) and runs a self-test.
# The API key is read with `read -s`: not echoed, not in shell history, and
# passed to python through the environment (never argv).
set -eu
REPO="$(cd "$(dirname "$0")/.." && pwd)"
CFG="${TRUSTGUARD_KIRO_CONFIG:-$HOME/.trustguard/kiro.json}"
command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }
umask 077
mkdir -p "$(dirname "$CFG")"
chmod 700 "$(dirname "$CFG")"

# current non-secret values, used as defaults
CUR_URL="$(CFG="$CFG" python3 -c 'import json,os
try:
    d=json.load(open(os.environ["CFG"])); print(d.get("data_url") or d.get("base_url") or "")
except Exception: print("")')"
CUR_URL="${CUR_URL:-https://trustguard.neuraltrust.ai}"
HAS_KEY="$(CFG="$CFG" python3 -c 'import json,os
try:
    print("yes" if str(json.load(open(os.environ["CFG"])).get("api_key") or "").strip() else "no")
except Exception: print("no")')"

printf 'TrustGuard data-plane URL (serves /v1/evaluate)%s: ' "${CUR_URL:+ [$CUR_URL]}"
IFS= read -r DATA_URL
DATA_URL="${DATA_URL:-$CUR_URL}"
if [ "$HAS_KEY" = yes ]; then
  printf 'Collector API key (tgk_..., input hidden, Enter keeps the current key): '
else
  printf 'Collector API key (tgk_..., input hidden): '
fi
IFS= read -rs API_KEY; echo
printf 'fail_mode [closed|open] (default closed): '
IFS= read -r FAIL_MODE
printf 'transform_action [mask|ask|deny] (default mask): '
IFS= read -r TRANSFORM
[ -n "$DATA_URL" ] || { echo "data URL is required" >&2; exit 1; }
[ -n "$API_KEY" ] || [ "$HAS_KEY" = yes ] || { echo "API key is required" >&2; exit 1; }

DATA_URL="$DATA_URL" API_KEY="$API_KEY" FAIL_MODE="${FAIL_MODE:-closed}" TRANSFORM="${TRANSFORM:-mask}" CFG="$CFG" \
python3 - <<'PY'
import json, os
path = os.environ["CFG"]
cfg = {}
if os.path.exists(path):
    try:
        cfg = json.load(open(path))
        if not isinstance(cfg, dict):
            cfg = {}
    except ValueError:
        cfg = {}
for legacy in ("base_url", "source_application", "rewrite_decision"):
    cfg.pop(legacy, None)
cfg["data_url"] = os.environ["DATA_URL"].strip().rstrip("/")
if os.environ["API_KEY"].strip():
    cfg["api_key"] = os.environ["API_KEY"].strip()
fm = os.environ["FAIL_MODE"].strip()
cfg["fail_mode"] = "open" if fm == "open" else "closed"
ta = os.environ["TRANSFORM"].strip()
cfg["transform_action"] = ta if ta in ("mask", "ask", "deny") else "mask"
cfg.setdefault("timeout_ms", 5000)
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
k = cfg.get("api_key", "")
print("written %s (key ...%s, fail_mode=%s, transform_action=%s)" % (
    path, k[-4:] if len(k) > 8 else "****", cfg["fail_mode"], cfg["transform_action"]))
PY
chmod 600 "$CFG"

# self-test: prefer the installed runtime, fall back to the repo copy
HOOK="${TRUSTGUARD_KIRO_HOME:-$HOME/.trustguard/kiro}/trustguard-hook.sh"
[ -f "$HOOK" ] || HOOK="$REPO/trustguard/trustguard-hook.sh"
LOGS="$(mktemp -d "${TMPDIR:-/tmp}/trustguard-kiro-selftest.XXXXXX")"
trap 'rm -rf "$LOGS"' EXIT
echo "Self-test: sending one harmless prompt to /v1/evaluate ..."
printf '%s' '{"hook_event_name":"UserPromptSubmit","session_id":"trustguard-setup-selftest","cwd":"/","prompt":"hello from the TrustGuard Kiro setup"}' \
  | TRUSTGUARD_DEBUG=1 TRUSTGUARD_KIRO_LOG_DIR="$LOGS" bash "$HOOK" setup-selftest >/dev/null 2>&1 && rc=0 || rc=$?
LOGS="$LOGS" python3 - "$rc" <<'PY'
import json, os, sys
try:
    lines = open(os.path.join(os.environ["LOGS"], "calls.jsonl")).read().splitlines()
    r = json.loads(lines[-1])
except Exception as e:  # noqa: BLE001
    print("FAIL: no self-test result (%s)" % e); sys.exit(1)
ok = r.get("http_status") == "200" and r.get("status") in ("allow", "report", "transform", "ask", "block")
print("%s: http_status=%s status=%s decision=%s latency_ms=%s%s" % (
    "OK" if ok else "FAIL", r.get("http_status"), r.get("status"), r.get("decision"),
    r.get("latency_ms"), (" error=" + str(r.get("error"))[:200]) if r.get("error") else ""))
sys.exit(0 if ok else 1)
PY
