#!/usr/bin/env python3
"""Native, fail-closed one-time approval prompts for the safety hook."""

import ctypes
import os
import subprocess
import sys


DEFAULT_TIMEOUT_SECONDS = 25
MAX_COMMAND_DISPLAY = 3000
MAX_CWD_DISPLAY = 1024


def _truncate(value, limit):
    value = str(value or "")
    if len(value) <= limit:
        return value
    return value[: limit - 1] + "…"


def build_prompt(request):
    command = _truncate(request.get("command"), MAX_COMMAND_DISPLAY)
    cwd = _truncate(request.get("cwd"), MAX_CWD_DISPLAY)
    category = request.get("category") or "destructive operation"
    reason = request.get("reason") or "This operation can remove or overwrite data."
    fingerprint = request.get("fingerprint") or "unavailable"
    tool_name = request.get("tool_name") or "unknown"

    return (
        "Codex is requesting one-time approval for a medium-risk operation.\n\n"
        f"Risk: {category}\n"
        f"Reason: {reason}\n"
        f"Tool: {tool_name}\n"
        f"Working directory: {cwd}\n"
        f"Request: {fingerprint}\n\n"
        "Exact input:\n"
        f"{command}\n\n"
        "Choose Yes / Allow once only if this exact operation is expected. "
        "The approval is not saved and cannot be reused."
    )


def _windows_prompt(message, timeout_seconds):
    """Show a topmost native Windows Yes/No dialog with an automatic timeout."""
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        message_box = user32.MessageBoxTimeoutW
        message_box.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_uint,
            ctypes.c_ushort,
            ctypes.c_uint,
        ]
        message_box.restype = ctypes.c_int

        mb_yesno = 0x00000004
        mb_iconwarning = 0x00000030
        mb_defbutton2 = 0x00000100
        mb_setforeground = 0x00010000
        mb_topmost = 0x00040000
        result = message_box(
            None,
            message,
            "Codex Safety Approval",
            mb_yesno | mb_iconwarning | mb_defbutton2 | mb_setforeground | mb_topmost,
            0,
            max(1, int(timeout_seconds)) * 1000,
        )
        return result == 6  # IDYES
    except Exception:
        return False


def _macos_prompt(message, timeout_seconds):
    """Show a native macOS dialog and return True only for Allow once."""
    script = r'''
set promptText to system attribute "CODEX_SAFETY_PROMPT"
set timeoutSeconds to (system attribute "CODEX_SAFETY_TIMEOUT") as integer
try
    set response to display dialog promptText with title "Codex Safety Approval" buttons {"Deny", "Allow once"} default button "Deny" cancel button "Deny" with icon caution giving up after timeoutSeconds
    if gave up of response then return "DENY"
    if button returned of response is "Allow once" then return "ALLOW"
on error
    return "DENY"
end try
return "DENY"
'''
    environment = os.environ.copy()
    environment["CODEX_SAFETY_PROMPT"] = message
    environment["CODEX_SAFETY_TIMEOUT"] = str(max(1, int(timeout_seconds)))
    try:
        result = subprocess.run(
            ["/usr/bin/osascript", "-e", script],
            capture_output=True,
            text=True,
            timeout=max(1, int(timeout_seconds)) + 3,
            env=environment,
            check=False,
        )
    except Exception:
        return False
    return result.returncode == 0 and result.stdout.strip() == "ALLOW"


def request_approval_once(request, timeout_seconds=DEFAULT_TIMEOUT_SECONDS, platform=None):
    """Ask the local user; unsupported or failed UI paths deny by default."""
    message = build_prompt(request)
    platform = platform or sys.platform
    if platform == "win32":
        return _windows_prompt(message, timeout_seconds)
    if platform == "darwin":
        return _macos_prompt(message, timeout_seconds)
    return False
