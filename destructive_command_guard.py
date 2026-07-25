#!/usr/bin/env python3
"""Cross-platform layered PreToolUse guard with one-time approvals."""

from dataclasses import dataclass
import hashlib
import json
import os
import re
import sys

from approval_prompt import (
    DEFAULT_TIMEOUT_SECONDS,
    MAX_COMMAND_DISPLAY,
    MAX_CWD_DISPLAY,
    request_approval_once,
)


HOME = os.path.normcase(os.path.abspath(os.path.expanduser("~")))
CODEX_HOME = os.path.normcase(os.path.join(HOME, ".codex"))
SSH_HOME = os.path.normcase(os.path.join(HOME, ".ssh"))
COMMAND_START = r"(?:^|[;&|]\s*)"
ENV_ASSIGNMENT = r"(?:[\w.-]+=(?:\"[^\"]*\"|'[^']*'|[^\s;&|]+)\s+)"
EXEC_PREFIX = rf"(?:(?:sudo|command|nohup)\s+)*(?:{ENV_ASSIGNMENT})*"
WRAPPER_PATTERNS = [
    re.compile(
        rf"^{EXEC_PREFIX}(?:bash|sh|zsh|dash|ksh)\s+"
        r"(?:--command|-[a-z]*c[a-z]*)\s+",
        re.I,
    ),
    re.compile(
        rf"^{EXEC_PREFIX}cmd(?:\.exe)?\s+(?:(?:/d|/s)\s+)*/c\s+",
        re.I,
    ),
    re.compile(
        rf"^{EXEC_PREFIX}(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+"
        r"(?:(?:-(?:noprofile|noninteractive|nologo))\s+|"
        r"(?:-(?:executionpolicy|ep)\s+\S+\s+))*"
        r"(?:-command|-c)\s+",
        re.I,
    ),
]

LOW = "low"
CONFIRM = "confirm"
HIGH = "high"
REQUIRED_BINDING_FIELDS = ("session_id", "turn_id", "tool_use_id", "cwd")
UNSAFE_DISPLAY_CHARS = frozenset(
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
TMP_ROOTS = ("/tmp",)


@dataclass(frozen=True)
class RiskDecision:
    level: str
    category: str
    reason: str


ALLOW_DECISION = RiskDecision(LOW, "safe", "")


def emit_deny(reason):
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }, ensure_ascii=False))


def emit_allow(command):
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": {"command": command},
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


def split_unquoted_command_clauses(command):
    """Split independent clauses without splitting quoted search patterns.

    Single pipes are intentionally not separators here: search output piped to
    another process is no longer a standalone, display-only search.
    """
    clauses = []
    start = 0
    quote = None
    escaped = False
    index = 0
    while index < len(command):
        char = command[index]
        if escaped:
            escaped = False
            index += 1
            continue
        if char in ("\\", "`") and quote != "'":
            escaped = True
            index += 1
            continue
        if quote:
            if char == quote:
                quote = None
            index += 1
            continue
        if char in ("'", '"'):
            quote = char
            index += 1
            continue

        separator_length = 0
        if char in ";\r\n":
            separator_length = 1
        elif char in "&|" and index + 1 < len(command) and command[index + 1] == char:
            separator_length = 2
        if separator_length:
            clauses.append(command[start:index])
            start = index + separator_length
            index = start
            continue
        index += 1
    clauses.append(command[start:])
    return clauses


def without_standalone_search_clauses(command):
    clauses = split_unquoted_command_clauses(command)
    return " ; ".join(clause for clause in clauses if not is_search_only(clause))


def has_delete_verb(command_lc):
    prefix = COMMAND_START + EXEC_PREFIX + r"(?:&\s*)?"
    patterns = [
        prefix + r"(rm|remove-item|ri|del|erase|rd|rmdir)\b",
    ]
    return any(re.search(pattern, command_lc, re.I) for pattern in patterns)


def has_directory_delete_verb(command_lc):
    prefix = COMMAND_START + EXEC_PREFIX + r"(?:&\s*)?"
    patterns = [
        prefix + r"(rd|rmdir)\b",
        prefix + r"rm\b(?=[^;&|]*\s-(?:[a-z]*d[a-z]*|-[^\s]*dir)\b)",
    ]
    return any(re.search(pattern, command_lc, re.I) for pattern in patterns)


def has_recursive_delete(command_lc):
    prefix = COMMAND_START + EXEC_PREFIX + r"(?:&\s*)?"
    patterns = [
        prefix + r"rm\s+-(?:[a-z]*r[a-z]*|-[^\s]*recursive)\b",
        prefix + r"(remove-item|ri|rm|del|erase)\b(?=[^;&|]*\s-(recurse|r)\b)",
        prefix + r"(rd|rmdir|del)\b(?=[^;&|]*\s/s\b)",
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

    protected_aliases = (
        "$home",
        "${home}",
        "$env:userprofile",
        "%userprofile%",
        "$pwd",
        "${pwd}",
        "%cd%",
    )
    if any(
        re.search(re.escape(alias) + r"(?=/|[\s\"']|$)", path_text)
        for alias in protected_aliases
    ):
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

    if re.search(r"(^|[\s\"'])(?:\.|\.\.)(?=[\s\"']|$)", path_text):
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
    prefix = COMMAND_START + EXEC_PREFIX
    patterns = [
        prefix + r"git\s+reset\b(?=[^;&|]*--hard)",
        prefix + r"git\s+clean\b(?=[^;&|]*-[a-z]*f)(?=[^;&|]*-[a-z]*(d|x))",
        prefix + r"docker\s+system\s+prune\b",
        prefix + r"docker\s+(volume|container|image|builder)\s+prune\b",
        prefix + r"docker\b(?=[^;&|]*\bprune\b)(?=[^;&|]*--volumes\b)",
    ]
    return any(re.search(pattern, command_lc, re.I) for pattern in patterns)


def has_inline_delete_api(command_lc):
    prefix = COMMAND_START + EXEC_PREFIX
    patterns = [
        prefix + r"(?:python(?:3(?:\.\d+)?)?(?:\.exe)?|py(?:\.exe)?)\s+(-c|/c)\b.*\b("
        r"shutil\.rmtree|os\.remove|os\.unlink|pathlib\.[a-z.]*unlink"
        r")\b",
        prefix + r"(?:python(?:3(?:\.\d+)?)?(?:\.exe)?|py(?:\.exe)?)\s+(-c|/c)\b.*\b("
        r"os\.system|subprocess\.(?:run|call|popen|check_call|check_output)"
        r")\b.*?(?:rm\s+-rf|remove-item|del\s+/s|rd\s+/s|rmdir\s+/s)",
        prefix + r"(?:python(?:3(?:\.\d+)?)?(?:\.exe)?|py(?:\.exe)?)\s+(-c|/c)\b.*\b("
        r"subprocess\.(?:run|call|popen|check_call|check_output)"
        r")\b.*\brm\b.*-(?:rf|r|d)\b",
        prefix + r"node(\.exe)?\s+(-e|--eval)\b.*(?:\bfs|require\([\"']fs[\"']\))\s*\.\s*(rm|rmsync|unlink|unlinksync|rmdir|rmdirsync)\b",
        prefix + r"node(\.exe)?\s+(-e|--eval)\b.*\b(child_process\.(?:exec|execsync|spawn|spawnsync))\b.*(?:rm\s+-rf|remove-item|del\s+/s|rd\s+/s|rmdir\s+/s)",
        prefix + r"node(\.exe)?\s+(-e|--eval)\b.*\b(child_process\.(?:exec|execsync|spawn|spawnsync))\b.*\brm\b.*-(?:rf|r|d)\b",
        prefix + r"node(\.exe)?\s+(-e|--eval)\b.*\b(child_process\.(?:exec|execsync|spawn|spawnsync))\b.*['\"]rm['\"].*['\"]-(?:rf|r|d)['\"]",
    ]
    return any(re.search(pattern, command_lc, re.I) for pattern in patterns)


def has_inline_shell_exec_delete(command_lc):
    python_command = re.search(
        COMMAND_START + EXEC_PREFIX
        + r"(?:python(?:3(?:\.\d+)?)?(?:\.exe)?|py(?:\.exe)?)\s+(?:-c|/c)\b",
        command_lc,
        re.I,
    )
    if python_command:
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

    node_command = re.search(
        COMMAND_START + EXEC_PREFIX + r"node(?:\.exe)?\s+(?:-e|--eval)\b",
        command_lc,
        re.I,
    )
    if node_command:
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
    prefix = COMMAND_START + EXEC_PREFIX
    patterns = [
        prefix + r"find\b[^;&|]*\s-delete\b",
        prefix + r"find\b[^;&|]*\s-exec(?:dir)?\s+[^;&|]*\b(rm|remove-item|del|erase|rd|rmdir)\b",
        prefix + r"xargs\b[^;&|]*\b(rm|remove-item|del|erase|rd|rmdir)\b",
    ]
    return any(re.search(pattern, command_lc, re.I) for pattern in patterns)


def is_explicit_tmp_child_path(value):
    path = str(value or "").strip().strip("\"'").replace("\\", "/").rstrip("/")
    if not path or re.search(r"[*?\[\]{}]", path):
        return False
    for root in TMP_ROOTS:
        if path == root:
            return False
        if not path.startswith(root + "/"):
            continue
        remainder = path[len(root) + 1:]
        if not remainder:
            return False
        parts = [part for part in remainder.split("/") if part]
        if not parts or any(part in (".", "..") for part in parts):
            return False
        return True
    return False


def shell_tokens(command):
    try:
        import shlex
        return shlex.split(command, posix=True)
    except Exception:
        return []


def is_safe_tmp_delete(command):
    tokens = shell_tokens(compact(command))
    if not tokens:
        return False

    executable = tokens[0].lower()
    if executable in ("sudo", "command", "nohup"):
        return is_safe_tmp_delete(" ".join(tokens[1:]))

    if "=" in executable and not executable.startswith(("/", "./", "../")):
        for index, token in enumerate(tokens):
            if "=" not in token:
                return is_safe_tmp_delete(" ".join(tokens[index:]))
        return False

    if executable in ("rm", "rmdir", "rd"):
        targets = [token for token in tokens[1:] if not token.startswith("-")]
        return bool(targets) and all(is_explicit_tmp_child_path(token) for token in targets)

    if executable == "find" and any(token in ("-delete", "-exec", "-execdir") for token in tokens):
        roots = []
        for token in tokens[1:]:
            if token.startswith("-"):
                break
            roots.append(token)
        return bool(roots) and all(is_explicit_tmp_child_path(token) for token in roots)

    return False


def extract_wrapper_payloads(command):
    normalized = compact(command)
    payloads = []
    for pattern in WRAPPER_PATTERNS:
        match = pattern.match(normalized)
        if not match:
            continue
        payload = normalized[match.end():].strip()
        for _ in range(2):
            if len(payload) >= 2 and payload[0] in ("'", '"') and payload[-1] == payload[0]:
                payload = payload[1:-1].strip()
            else:
                break
        script_block = re.fullmatch(r"&?\s*\{(.*)\}\s*", payload, re.S)
        if script_block:
            payload = script_block.group(1).strip()
        if payload:
            payloads.append(payload)
    return payloads


def classify_shell_command(command):
    if not isinstance(command, str) or not command.strip():
        return ALLOW_DECISION

    normalized = compact(command)

    if is_search_only(normalized):
        return ALLOW_DECISION

    normalized = compact(without_standalone_search_clauses(normalized))
    if not normalized:
        return ALLOW_DECISION

    payloads = extract_wrapper_payloads(normalized)
    for payload in payloads:
        decision = classify_shell_command(payload)
        if decision.level != LOW:
            return RiskDecision(
                decision.level,
                decision.category,
                decision.reason + " Wrapped shell invocation was also inspected.",
            )
    if payloads:
        return ALLOW_DECISION

    command_lc = norm_text(normalized)

    delete_verb = has_delete_verb(command_lc)
    file_tree_delete = has_file_tree_delete(command_lc)
    inline_delete = has_inline_delete_api(command_lc) or has_inline_shell_exec_delete(command_lc)
    protected_target = has_protected_target(command_lc)

    if has_high_risk_system_command(command_lc):
        return RiskDecision(
            HIGH,
            "system or disk destruction",
            "Disk formatting, partitioning, or system-wipe commands are always blocked.",
        )

    if protected_target and (delete_verb or file_tree_delete or inline_delete):
        return RiskDecision(
            HIGH,
            "protected-path deletion",
            "Deletion targets a protected root, home, current directory, .codex, .ssh, or .git path.",
        )

    if inline_delete:
        return RiskDecision(
            HIGH,
            "indirect code-driven deletion",
            "Deletion hidden inside Python or Node code cannot be safely scoped for one-time approval.",
        )

    if (delete_verb or file_tree_delete) and is_safe_tmp_delete(normalized):
        return ALLOW_DECISION

    if has_git_or_docker_destructive(command_lc):
        return RiskDecision(
            CONFIRM,
            "destructive git or Docker cleanup",
            "The operation may discard uncommitted work, images, containers, or volumes.",
        )

    if file_tree_delete:
        return RiskDecision(
            CONFIRM,
            "file-tree deletion",
            "find/xargs can delete many matched files in one operation.",
        )

    if has_recursive_delete(command_lc):
        return RiskDecision(
            CONFIRM,
            "recursive deletion",
            "Recursive deletion can remove an entire directory tree.",
        )

    if has_directory_delete_verb(command_lc):
        return RiskDecision(
            CONFIRM,
            "directory deletion",
            "The operation removes a directory rather than a single file.",
        )

    if has_wildcard_delete(command_lc):
        return RiskDecision(
            CONFIRM,
            "wildcard or batch deletion",
            "The exact matched files are not visible before execution.",
        )

    if delete_verb:
        return RiskDecision(
            CONFIRM,
            "single-file deletion",
            "Deleting even one explicit file requires one-time user approval.",
        )

    return ALLOW_DECISION


def classify_patch(command):
    if not isinstance(command, str) or not command.strip():
        return ALLOW_DECISION
    deleted_paths = [
        match.strip()
        for match in re.findall(r"^\*\*\* Delete File:\s*(.+?)\s*$", command, re.M)
    ]
    if not deleted_paths:
        return ALLOW_DECISION
    if any(has_protected_target(norm_text(path)) for path in deleted_paths):
        return RiskDecision(
            HIGH,
            "protected-file deletion",
            "The patch deletes a file under a protected root, home, .codex, .ssh, or .git path.",
        )
    count = len(deleted_paths)
    return RiskDecision(
        CONFIRM,
        "patch file deletion",
        f"The patch deletes {count} explicit file{'s' if count != 1 else ''}.",
    )


def classify_tool_call(tool_name, command):
    if str(tool_name or "").lower() == "apply_patch":
        return classify_patch(command)
    return classify_shell_command(command)


def evaluate_command(command):
    """Backward-compatible helper: return a reason for non-low-risk commands."""
    decision = classify_shell_command(command)
    if decision.level == LOW:
        return None
    return decision.reason


def approval_fingerprint(payload, command):
    binding = {
        "command": str(command),
        "cwd": str(payload.get("cwd") or ""),
        "session_id": str(payload.get("session_id") or ""),
        "turn_id": str(payload.get("turn_id") or ""),
        "tool_name": str(payload.get("tool_name") or ""),
        "tool_use_id": str(payload.get("tool_use_id") or ""),
    }
    serialized = json.dumps(binding, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]


def has_unsafe_display_characters(value):
    for char in str(value):
        if char in UNSAFE_DISPLAY_CHARS:
            return True
        if ord(char) < 32 and char not in "\t\r\n":
            return True
    return False


def build_approval_request(payload, command, decision):
    if any(
        not isinstance(payload.get(field), str) or not payload[field]
        for field in REQUIRED_BINDING_FIELDS
    ):
        return None
    if len(str(command)) > MAX_COMMAND_DISPLAY or len(str(payload["cwd"])) > MAX_CWD_DISPLAY:
        return None
    if has_unsafe_display_characters(command) or has_unsafe_display_characters(payload["cwd"]):
        return None
    return {
        "command": command,
        "cwd": payload["cwd"],
        "session_id": payload["session_id"],
        "turn_id": payload["turn_id"],
        "tool_name": payload.get("tool_name") or "Bash",
        "tool_use_id": payload["tool_use_id"],
        "category": decision.category,
        "reason": decision.reason,
        "fingerprint": approval_fingerprint(payload, command),
    }


def main():
    try:
        input_stream = getattr(sys.stdin, "buffer", sys.stdin)
        raw_input = input_stream.read()
        if isinstance(raw_input, bytes):
            raw_input = raw_input.decode("utf-8-sig")
        payload = json.loads(raw_input or "{}")
    except Exception:
        emit_deny("Safety hook blocked the tool call because its JSON input could not be parsed.")
        return 0

    if not isinstance(payload, dict):
        emit_deny("Safety hook blocked the tool call because its input was not a JSON object.")
        return 0

    tool_input = payload.get("tool_input", {})
    if not isinstance(tool_input, dict) or not isinstance(tool_input.get("command"), str):
        emit_deny("Safety hook blocked the tool call because tool_input.command was missing or invalid.")
        return 0
    command = tool_input["command"]
    tool_name = payload.get("tool_name")
    if not isinstance(tool_name, str) or tool_name.lower() not in ("bash", "apply_patch"):
        emit_deny("Safety hook blocked an unexpected tool type rather than failing open.")
        return 0
    try:
        decision = classify_tool_call(tool_name, command)
    except Exception:
        emit_deny("Safety hook classification failed; the tool call was denied by default.")
        return 0

    if decision.level == HIGH:
        emit_deny("High-risk operation blocked: " + decision.reason)
        return 0

    if decision.level == CONFIRM:
        request = build_approval_request(payload, command, decision)
        if request is None:
            emit_deny(
                "One-time approval unavailable because binding fields are missing or the exact "
                "input is too long to display safely. Split the operation into a smaller command."
            )
            return 0
        try:
            approved = request_approval_once(request, DEFAULT_TIMEOUT_SECONDS)
        except Exception:
            approved = False
        if approved:
            emit_allow(command)
        else:
            emit_deny(
                "One-time approval was denied, timed out, or the native UI was unavailable. "
                + decision.reason
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
