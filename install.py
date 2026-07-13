#!/usr/bin/env python3
"""Install the safety hook without replacing unrelated Codex hooks."""

import argparse
import json
import os
from pathlib import Path
import py_compile
import shlex
import shutil
import subprocess
import sys
from datetime import datetime


HOOK_FILENAME = "destructive_command_guard.py"


def hook_command(interpreter, hook_path):
    if os.name == "nt":
        return subprocess.list2cmdline([str(interpreter), str(hook_path)])
    return shlex.join([str(interpreter), str(hook_path)])


def is_guard_entry(entry):
    for hook in entry.get("hooks", []):
        command = hook.get("command", "")
        if HOOK_FILENAME in command:
            return True
    return False


def install(codex_home, dry_run=False):
    source = Path(__file__).resolve().with_name(HOOK_FILENAME)
    codex_home = Path(codex_home).expanduser().resolve()
    hooks_dir = codex_home / "hooks"
    destination = hooks_dir / HOOK_FILENAME
    hooks_json = codex_home / "hooks.json"
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    if not source.is_file():
        raise FileNotFoundError(f"Hook source not found: {source}")

    data = {}
    if hooks_json.exists():
        with hooks_json.open("r", encoding="utf-8-sig") as handle:
            data = json.load(handle)
        if not isinstance(data, dict):
            raise ValueError(f"Expected a JSON object in {hooks_json}")

    hooks = data.setdefault("hooks", {})
    pre_tool_use = hooks.setdefault("PreToolUse", [])
    if not isinstance(pre_tool_use, list):
        raise ValueError("hooks.PreToolUse must be a JSON array")

    command = hook_command(Path(sys.executable).resolve(), destination)
    entry = {
        "matcher": "Bash",
        "hooks": [
            {
                "type": "command",
                "command": command,
                "timeout": 5,
                "statusMessage": "Checking shell command safety",
            }
        ],
    }
    hooks["PreToolUse"] = [item for item in pre_tool_use if not is_guard_entry(item)] + [entry]

    if dry_run:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return

    hooks_dir.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        shutil.copy2(destination, destination.with_name(f"{HOOK_FILENAME}.bak-{timestamp}"))
    if hooks_json.exists():
        shutil.copy2(hooks_json, hooks_json.with_name(f"hooks.json.bak-{timestamp}"))

    shutil.copy2(source, destination)
    py_compile.compile(str(destination), doraise=True)

    temporary = hooks_json.with_name("hooks.json.tmp-codex-safety-hook")
    with temporary.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    os.replace(temporary, hooks_json)

    print(f"Installed hook: {destination}")
    print(f"Updated config: {hooks_json}")
    print("Restart Codex, then review/trust the hook in /hooks if prompted.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--codex-home",
        default=os.environ.get("CODEX_HOME", "~/.codex"),
        help="Codex home directory (default: CODEX_HOME or ~/.codex)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print merged hooks.json without writing files")
    args = parser.parse_args()
    install(args.codex_home, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
