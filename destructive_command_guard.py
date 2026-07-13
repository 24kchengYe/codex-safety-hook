#!/usr/bin/env python3
"""Lightweight cross-platform PreToolUse guard for Codex shell commands."""

import json
import os
import re
import sys


HOME = os.path.normcase(os.path.abspath(os.path.expanduser("~")))
CODEX_HOME = os.path.normcase(os.path.join(HOME, ".codex"))
SSH_HOME = os.path.normcase(os.path.join(HOME, ".ssh"))
WRAPPER_PATTERNS = [
    re.compile(r"^(?:(?:sudo|command|nohup)\s+)*(?:(?:[\w.-]+=[^;&|]+\s+)*)"
               r"(?:(?:bash|sh|zsh|dash|ksh)\s+-(?:l\s+)?c\s+)", re.I),
    re.compile(r"^(?:(?:sudo|command|nohup)\s+)*(?:(?:[\w.-]+=[^;&|]+\s+)*)"
               r"(?:cmd(?:\.exe)?\s+/c\s+)", re.I),
    re.compile(r"^(?:(?:sudo|command|nohup)\s+)*(?:(?:[\w.-]+=[^;&|]+\s+)*)"
               r"(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+(?:-command|-c)\s+", re.I),
]


def emit_deny(reason):
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }, ensure_ascii=False))


def compact(command):
    command = command.replace("\u00a0", " ")
    command = command.replace("\u200b", "")
    command = command.replace("\u2018", "'").replace("\u2019", "'")
    command = command.replace("\u201c", '"').replace("\u201d", '"')
    return re.sub(r"\s+", " ", command).strip()


def norm_text(command):
    return compact(command).lower()


def has_unquoted_shell_operator(command):
    quote = None
    escaped = False
    for char in command:
        if escaped:
            escaped = False
            continue
        if char in ("\\", "`") and quote != "'":
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            continue
        if char in ";&|":
            return True
    return False


def is_search_only(command):
    stripped = compact(command).lstrip()
    is_search = re.match(r"^(rg|grep|findstr|select-string)\b", stripped, re.I)
    return is_search is not None and not has_unquoted_shell_operator(stripped)


def has_delete_verb(command_lc):
    start = r"(^|[;&|]\s*)"
    wrappers = r"(?:(?:sudo|command|nohup)\s+)*"
    patterns = [
        start + wrappers + r"(?:&\s*)?(rm|remove-item|ri|del|erase|rd|rmdir)\b",
        start + r"cmd(\.exe)?\s+/c\s+(del|rd|rmdir)\b",
        start + r"powershell(\.exe)?\b.*\b(remove-item|ri|del|erase|rm)\b",
        start + r"pwsh(\.exe)?\b.*\b(remove-item|ri|del|erase|rm)\b",
    ]
    return any(re.search(pattern, command_lc, re.I) for pattern in patterns)


def has_directory_delete_verb(command_lc):
    patterns = [
        r"(^|[;&|]\s*)(?:(?:sudo|command|nohup)\s+)*(rd|rmdir)\b",
        r"\brm\b(?=.*\s-(?:[a-z]*d[a-z]*|-[^\s]*dir))",
    ]
    return any(re.search(pattern, command_lc, re.I) for pattern in patterns)


def has_recursive_delete(command_lc):
    patterns = [
        r"\brm\s+-(?:[a-z]*r[a-z]*|-[^\s]*recursive)",
        r"\b(remove-item|ri|rm|del|erase)\b(?=.*\s-(recurse|r)\b)",
        r"\b(rd|rmdir|del)\b(?=.*\s/s\b)",
        r"\bcmd(\.exe)?\s+/c\s+(rd|rmdir|del)\b(?=.*\s/s\b)",
    ]
    return any(re.search(pattern, command_lc, re.I) for pattern in patterns)


def has_wildcard_delete(command_lc):
    return has_delete_verb(command_lc) and re.search(r"[*?]", command_lc) is not None


def _path_key(path):
    # HOME/CODEX_HOME/SSH_HOME are resolved at startup. Avoid resolving them
    # again here so Windows can still evaluate macOS-style absolute paths in
    # tests and shared configurations.
    return str(path).replace("\\", "/").rstrip("/").lower()


def _contains_path(command_path_text, path):
    key = _path_key(path)
    return re.search(re.escape(key) + r"(?=/|[\s\"']|$)", command_path_text) is not None


def has_protected_target(command_lc):
    path_text = command_lc.replace("\\", "/")

    protected_aliases = [
        "$home",
        "${home}",
        "$env:userprofile",
        "%userprofile%",
    ]
    if any(alias in path_text for alias in protected_aliases):
        return True

    for protected_path in (HOME, CODEX_HOME, SSH_HOME):
        if _contains_path(path_text, protected_path):
            return True

    protected_posix_roots = (
        "/applications",
        "/bin",
        "/etc",
        "/library",
        "/private",
        "/sbin",
        "/system",
        "/usr",
        "/var",
    )
    if any(re.search(re.escape(path) + r"(?=/|[\s\"']|$)", path_text)
           for path in protected_posix_roots):
        return True

    if re.search(r"(^|[/\s\"'])\.(codex|ssh|git)(?=/|[\s\"']|$)", path_text):
        return True

    if re.search(r"(^|[\s\"'])~(?=/|[\s\"']|$)", path_text):
        return True

    if re.search(r"(^|[\s\"'])[a-z]:/(?=$|[\s\"'])", path_text):
        return True

    if re.search(r"(^|[\s\"'])/(?=$|[/\s\"'])", path_text):
        return True

    return False


def has_high_risk_system_command(command_lc):
    patterns = [
        # Match the disk-formatting executable only at a command boundary.
        # This avoids PowerShell's Format-List / Format-Table cmdlets and
        # parameters such as Get-Date -Format o.
        r"(^|[;&|]\s*)(?:&\s*)?(?:[\"']?[a-z]:\\[^;&|\"']*\\)?format(\.com|\.exe)?[\"']?(?=\s|$)",
        r"(^|[;&|]\s*)cmd(\.exe)?\s+/c\s+format(\.com|\.exe)?(?=\s|$)",
        r"\bformat-volume\b",
        r"\bclear-disk\b",
        r"\bremove-partition\b",
        r"\bdiskpart\b",
        r"\bvssadmin\s+delete\s+shadows\b",
        r"\bwmic\s+shadowcopy\s+delete\b",
        r"\bcipher\s+/w\b",
        r"\bbcdedit\s+/delete\b",
        r"(^|[;&|]\s*)(?:sudo\s+)?diskutil\s+(erasedisk|erasevolume|partitiondisk)\b",
        r"(^|[;&|]\s*)(?:sudo\s+)?diskutil\s+apfs\s+deletevolume\b",
        r"\bmkfs\.",
        r"\bdd\s+if=",
        r">\s*/dev/sd[a-z]",
        r"\bwipefs\b",
        r"\bfdisk\b",
        r"\bparted\b",
    ]
    return any(re.search(pattern, command_lc, re.I) for pattern in patterns)


def has_git_or_docker_destructive(command_lc):
    patterns = [
        r"\bgit\s+reset\b(?=.*--hard)",
        r"\bgit\s+clean\b(?=.*-[a-z]*f)(?=.*-[a-z]*(d|x))",
        r"\bdocker\s+system\s+prune\b",
        r"\bdocker\s+(volume|container|image|builder)\s+prune\b",
        r"\bdocker\b.*\bprune\b.*--volumes\b",
    ]
    return any(re.search(pattern, command_lc, re.I) for pattern in patterns)


def has_inline_delete_api(command_lc):
    patterns = [
        r"\b(?:python(?:3(?:\.\d+)?)?(?:\.exe)?|py(?:\.exe)?)\s+(-c|/c)\b.*\b("
        r"shutil\.rmtree|os\.remove|os\.unlink|pathlib\.[a-z.]*unlink"
        r")\b",
        r"\b(?:python(?:3(?:\.\d+)?)?(?:\.exe)?|py(?:\.exe)?)\s+(-c|/c)\b.*\b("
        r"os\.system|subprocess\.(?:run|call|popen|check_call|check_output)"
        r")\b.*?(?:rm\s+-rf|remove-item|del\s+/s|rd\s+/s|rmdir\s+/s)",
        r"\b(?:python(?:3(?:\.\d+)?)?(?:\.exe)?|py(?:\.exe)?)\s+(-c|/c)\b.*\b("
        r"subprocess\.(?:run|call|popen|check_call|check_output)"
        r")\b.*\brm\b.*-(?:rf|r|d)\b",
        r"\bnode(\.exe)?\s+(-e|--eval)\b.*(?:\bfs|require\([\"']fs[\"']\))\s*\.\s*(rm|rmsync|unlink|unlinksync|rmdir|rmdirsync)\b",
        r"\bnode(\.exe)?\s+(-e|--eval)\b.*\b(child_process\.(?:exec|execsync|spawn|spawnsync))\b.*(?:rm\s+-rf|remove-item|del\s+/s|rd\s+/s|rmdir\s+/s)",
        r"\bnode(\.exe)?\s+(-e|--eval)\b.*\b(child_process\.(?:exec|execsync|spawn|spawnsync))\b.*\brm\b.*-(?:rf|r|d)\b",
        r"\bnode(\.exe)?\s+(-e|--eval)\b.*\b(child_process\.(?:exec|execsync|spawn|spawnsync))\b.*['\"]rm['\"].*['\"]-(?:rf|r|d)['\"]",
    ]
    return any(re.search(pattern, command_lc, re.I) for pattern in patterns)


def has_inline_shell_exec_delete(command_lc):
    python_markers = ("python ", "python3 ", "py ")
    if any(marker in command_lc for marker in python_markers) and (" -c " in command_lc or " /c " in command_lc):
        if ("os.system" in command_lc or "subprocess." in command_lc) and (
            "rm -rf" in command_lc
            or "remove-item" in command_lc
            or "del /s" in command_lc
            or "rd /s" in command_lc
            or "rmdir /s" in command_lc
            or "subprocess.run(['rm'" in command_lc
            or "subprocess.call(['rm'" in command_lc
            or "subprocess.popen(['rm'" in command_lc
        ):
            return True

    if ("node " in command_lc or "node.exe" in command_lc) and (" -e " in command_lc or " --eval " in command_lc):
        if "child_process" in command_lc and (
            "rm -rf" in command_lc
            or "remove-item" in command_lc
            or "del /s" in command_lc
            or "rd /s" in command_lc
            or "rmdir /s" in command_lc
            or "spawn('rm'" in command_lc
            or 'spawn("rm"' in command_lc
            or "exec('rm'" in command_lc
            or 'exec("rm"' in command_lc
        ):
            return True

    return False


def has_file_tree_delete(command_lc):
    patterns = [
        r"\bfind\b.*\s-delete\b",
        r"\bfind\b.*\s-exec(?:dir)?\s+.*\b(rm|remove-item|del|erase|rd|rmdir)\b",
        r"\bxargs\b.*\b(rm|remove-item|del|erase|rd|rmdir)\b",
    ]
    return any(re.search(pattern, command_lc, re.I) for pattern in patterns)


def extract_wrapper_payloads(command):
    payloads = []
    for pattern in WRAPPER_PATTERNS:
        match = pattern.match(command)
        if not match:
            continue
        payload = command[match.end():].strip()
        if payload:
            payloads.append(payload)
    return payloads


def evaluate_command(command):
    if not isinstance(command, str) or not command.strip():
        return None

    if is_search_only(command):
        return None

    command_lc = norm_text(command)

    for payload in extract_wrapper_payloads(command):
        reason = evaluate_command(payload)
        if reason:
            return reason + " Wrapped shell invocation was also inspected."

    if has_high_risk_system_command(command_lc):
        return "High-risk system or disk command blocked. Ask the user before retrying with a safer, explicit command."

    if has_git_or_docker_destructive(command_lc):
        return "Destructive git/docker cleanup blocked. Ask the user to confirm the exact cleanup scope before retrying."

    if has_inline_delete_api(command_lc):
        return "Inline deletion API blocked. Ask the user before running code that deletes files or directories."

    if has_inline_shell_exec_delete(command_lc):
        return "Inline shell execution that deletes files or directories is blocked."

    if has_file_tree_delete(command_lc):
        return "File tree deletion helpers like find/xargs are blocked when they delete files or directories."

    if has_delete_verb(command_lc) and has_protected_target(command_lc):
        return "Deletion targeting a protected path is blocked. Protected paths include home, system roots, .codex, .ssh, and .git."

    if has_recursive_delete(command_lc):
        return "Recursive directory deletion is blocked. Ask the user to confirm the exact directory and safer cleanup plan."

    if has_directory_delete_verb(command_lc):
        return "Directory deletion is blocked. Ask the user to confirm the exact directory before retrying."

    if has_wildcard_delete(command_lc):
        return "Wildcard or batch deletion is blocked. Ask the user to confirm the matched files before retrying."

    return None


def main():
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except Exception:
        return 0

    command = payload.get("tool_input", {}).get("command", "")
    reason = evaluate_command(command)
    if reason:
        emit_deny(reason)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
