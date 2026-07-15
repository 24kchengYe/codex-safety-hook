import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("approval_prompt", ROOT / "approval_prompt.py")
approval = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(approval)


class ApprovalPromptTests(unittest.TestCase):
    def request(self):
        return {
            "command": "rm /tmp/file.txt",
            "cwd": "/tmp/project",
            "tool_name": "Bash",
            "category": "single-file deletion",
            "reason": "Deleting one file requires approval.",
            "fingerprint": "0123456789abcdef",
        }

    def test_prompt_shows_exact_binding_and_non_reuse_warning(self):
        message = approval.build_prompt(self.request())
        self.assertIn("rm /tmp/file.txt", message)
        self.assertIn("/tmp/project", message)
        self.assertIn("0123456789abcdef", message)
        self.assertIn("cannot be reused", message)

    def test_platform_dispatch_and_unsupported_platform_fail_closed(self):
        with patch.object(approval, "_windows_prompt", return_value=True) as windows:
            self.assertTrue(approval.request_approval_once(self.request(), platform="win32"))
            windows.assert_called_once()
        with patch.object(approval, "_macos_prompt", return_value=True) as macos:
            self.assertTrue(approval.request_approval_once(self.request(), platform="darwin"))
            macos.assert_called_once()
        self.assertFalse(approval.request_approval_once(self.request(), platform="linux"))

    def test_macos_accepts_only_explicit_allow_marker(self):
        allowed = subprocess.CompletedProcess([], 0, stdout="ALLOW\n", stderr="")
        denied = subprocess.CompletedProcess([], 0, stdout="DENY\n", stderr="")
        with patch.object(approval.subprocess, "run", return_value=allowed):
            self.assertTrue(approval._macos_prompt("message", 1))
        with patch.object(approval.subprocess, "run", return_value=denied):
            self.assertFalse(approval._macos_prompt("message", 1))
        with patch.object(approval.subprocess, "run", side_effect=subprocess.TimeoutExpired([], 1)):
            self.assertFalse(approval._macos_prompt("message", 1))


if __name__ == "__main__":
    unittest.main()
