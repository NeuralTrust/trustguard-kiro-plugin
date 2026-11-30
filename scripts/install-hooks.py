#!/usr/bin/env python3
"""Write the TrustGuard hook definitions into <workspace>/.kiro/hooks/ with an
absolute path to the installed trustguard-hook.sh (Kiro runs hook commands
with the workspace as cwd, so relative paths are unreliable).

usage: install-hooks.py install   TEMPLATES_DIR HOOK_SCRIPT WORKSPACE
       install-hooks.py uninstall WORKSPACE
"""
import json
import shlex
import sys
from pathlib import Path

PLACEHOLDER = "'__TRUSTGUARD_HOOK__'"
NAMES = ("trustguard-prompt-submit.json", "trustguard-pre-tool.json", "trustguard-post-tool.json")


def install(templates, hook_script, workspace):
    hook = Path(hook_script).resolve()
    if not hook.is_file():
        raise SystemExit("missing %s" % hook)
    ws = Path(workspace).expanduser().resolve()
    if not ws.is_dir():
        raise SystemExit("workspace not found: %s" % ws)
    target = ws / ".kiro" / "hooks"
    target.mkdir(parents=True, exist_ok=True)
    for name in NAMES:
        doc = json.loads((Path(templates) / name).read_text())
        for h in doc["hooks"]:
            cmd = h["action"]["command"]
            if PLACEHOLDER not in cmd:
                raise SystemExit("template %s has no %s placeholder" % (name, PLACEHOLDER))
            h["action"]["command"] = cmd.replace(PLACEHOLDER, shlex.quote(str(hook)))
        (target / name).write_text(json.dumps(doc, indent=2) + "\n")
        print("wrote %s" % (target / name))


def uninstall(workspace):
    target = Path(workspace).expanduser().resolve() / ".kiro" / "hooks"
    for name in NAMES:
        p = target / name
        if p.exists():
            p.unlink()
            print("removed %s" % p)


def main():
    if len(sys.argv) == 5 and sys.argv[1] == "install":
        install(*sys.argv[2:])
    elif len(sys.argv) == 3 and sys.argv[1] == "uninstall":
        uninstall(sys.argv[2])
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
