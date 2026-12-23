import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("destructive_command_guard", ROOT / "destructive_command_guard.py")
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)


class GuardTests(unittest.TestCase):
    def assert_allowed(self, command):
        self.assertIsNone(guard.evaluate_command(command), command)

    def assert_denied(self, command):
        self.assertIsNotNone(guard.evaluate_command(command), command)

    def assert_level(self, command, level):
        self.assertEqual(guard.classify_shell_command(command).level, level, command)

    def test_safe_windows_process_and_formatting_commands(self):
        self.assert_allowed("Get-Process -Name Codex | Format-List")
        self.assert_allowed("Get-Date -Format o")
        self.assert_allowed("Stop-Process -Name Codex -Force")
        self.assert_allowed("taskkill /IM Codex.exe /F")

    def test_risk_levels(self):
        self.assert_level("Get-Process -Name Codex", guard.LOW)
        self.assert_level("rm /tmp/one-known-file.txt", guard.CONFIRM)
        self.assert_level("sudo rm -rf /tmp/example", guard.CONFIRM)
        self.assert_level("find /tmp/example -type f -delete", guard.CONFIRM)
        self.assert_level("find . -type f -delete", guard.HIGH)
        self.assert_level("git reset --hard HEAD~1", guard.CONFIRM)
        self.assert_level("format C:", guard.HIGH)
        self.assert_level("python3 -c \"import shutil; shutil.rmtree('/tmp/example')\"", guard.HIGH)

    def test_real_disk_formatting_is_denied(self):
        self.assert_denied("format C:")
        self.assert_denied("cmd /c format D:")
        self.assert_denied("Format-Volume -DriveLetter E")
        self.assert_denied("sudo diskutil eraseDisk APFS Empty /dev/disk9")

    def test_searching_for_dangerous_text_is_allowed(self):
        self.assert_allowed('rg -n "rm -rf" README.md')
        self.assert_allowed(
            'rg -n "format-volume|mkfs|diskutil" README.md; git diff --stat'
        )
        self.assert_denied('rg -n "needle" README.md; sudo rm -rf build-output')
        self.assert_level('rg -n "format" README.md; format C:', guard.HIGH)

    def test_mac_home_and_system_paths_are_protected(self):
        with patch.object(guard, "HOME", "/Users/alice"), \
             patch.object(guard, "CODEX_HOME", "/Users/alice/.codex"), \
             patch.object(guard, "SSH_HOME", "/Users/alice/.ssh"):
            self.assert_denied("rm /Users/alice/Documents/data.txt")
            self.assert_level("find /Users/alice/Documents -delete", guard.HIGH)
            self.assert_denied("rm ~/.codex/config.toml")
            self.assert_denied("rm /etc/hosts")
            self.assert_level("rm /tmp/one-known-file.txt", guard.CONFIRM)

    def test_explicit_tmp_child_deletion_requires_confirmation(self):
        self.assert_level("rm /tmp/one-known-file.txt", guard.CONFIRM)
        self.assert_level("rm -f /tmp/one-known-file.txt", guard.CONFIRM)
        self.assert_level("rm -rf /tmp/codex-build-output", guard.CONFIRM)
        self.assert_level("sudo rm -rf /tmp/codex-build-output", guard.CONFIRM)
        self.assert_level("FOO=1 rm -rf /tmp/codex-build-output", guard.CONFIRM)
        self.assert_level('bash -lc "rm -rf /tmp/codex-build-output"', guard.CONFIRM)
        self.assert_level("find /tmp/codex-build-output -type f -delete", guard.CONFIRM)
        self.assert_level("find /tmp/codex-build-output -type f -exec rm -f {} +", guard.CONFIRM)

    def test_tmp_root_wildcards_and_ambiguous_targets_still_need_approval(self):
        self.assert_level("rm -rf /tmp", guard.CONFIRM)
        self.assert_level("rm -rf /tmp/", guard.CONFIRM)
        self.assert_level("rm -rf /tmp/*", guard.CONFIRM)
        self.assert_level("rm -rf /tmp/../tmp/codex-build-output", guard.CONFIRM)
        self.assert_level("find /tmp -type f -delete", guard.CONFIRM)
        self.assert_level("find /tmp/* -type f -delete", guard.CONFIRM)
        self.assert_level("xargs rm -rf /tmp/codex-build-output", guard.CONFIRM)

    def test_protected_aliases_require_path_boundaries(self):
        self.assertFalse(guard.has_protected_target("/tmp/$pwd.txt"))
        self.assertTrue(guard.has_protected_target("$pwd/file.txt"))

    def test_windows_home_is_protected(self):
        with patch.object(guard, "HOME", r"C:\Users\ASUS"), \
             patch.object(guard, "CODEX_HOME", r"C:\Users\ASUS\.codex"), \
             patch.object(guard, "SSH_HOME", r"C:\Users\ASUS\.ssh"):
            self.assert_denied(r"Remove-Item C:\Users\ASUS\.codex\config.toml")
            self.assert_denied(r'cmd /c "del C:\Users\ASUS\.codex\config.toml"')
            self.assert_denied(
                r'powershell -NoProfile -Command "Remove-Item C:\Users\ASUS\.codex\config.toml"'
            )
            self.assert_denied(
                r'powershell -Command "& { Remove-Item C:\Users\ASUS\.codex\config.toml }"'
            )

    def test_wrapped_commands_are_unquoted_and_inspected(self):
        with patch.object(guard, "HOME", "/Users/alice"), \
             patch.object(guard, "CODEX_HOME", "/Users/alice/.codex"), \
             patch.object(guard, "SSH_HOME", "/Users/alice/.ssh"):
            self.assert_denied('bash -lc "rm /Users/alice/Documents/data.txt"')
            self.assert_denied('bash -c "rm /Users/alice/.codex/config.toml"')
            self.assert_denied("sh -c 'rm /Users/alice/.ssh/config'")
            self.assert_denied('  bash -lc "rm /Users/alice/Documents/data.txt"')
            self.assert_denied('bash -lc "rmdir /Users/alice/project"')

    def test_wrapped_disk_formatting_is_denied(self):
        self.assert_denied('bash -lc "format C:"')
        self.assert_denied('cmd /c "format C:"')
        self.assert_denied('powershell -NoProfile -Command "format C:"')

    def test_printing_or_logging_dangerous_text_is_allowed(self):
        self.assert_allowed("echo rm -rf")
        self.assert_allowed('bash -lc "echo rm -rf"')
        self.assert_allowed("sh -c \"printf 'rm -rf'\"")
        self.assert_allowed("python3 -c \"print('rm -rf')\"")
        self.assert_allowed("node -e \"console.log('rm -rf')\"")
        self.assert_allowed("echo git reset --hard")
        self.assert_allowed("echo find . -delete")

    def test_recursive_directory_and_inline_deletion_are_denied(self):
        self.assert_denied("sudo rm -rf build-output")
        self.assert_denied("rmdir empty-directory")
        self.assert_denied("python3 -c \"import shutil; shutil.rmtree('/tmp/example')\"")
        self.assert_denied("node -e \"require('fs').rmSync('/tmp/example', {recursive:true})\"")
        self.assert_denied("bash -lc \"rm -rf build-output\"")
        self.assert_denied("sudo bash -lc \"rm -rf build-output\"")
        self.assert_denied("FOO=1 bash -lc \"rm -rf build-output\"")
        self.assert_denied("sh -c 'rm -rf build-output'")
        self.assert_denied("python3 -c \"import os; os.system('rm -rf /tmp/example')\"")
        self.assert_denied("python3 -c \"import subprocess; subprocess.run(['rm', '-rf', '/tmp/example'])\"")
        self.assert_denied("node -e \"require('child_process').spawn('rm', ['-rf', '/tmp/example'])\"")
        self.assert_denied("find . -type f -delete")
        self.assert_denied("find . -type f -exec rm -f {} +")
        self.assert_denied("xargs rm -rf")

    def test_destructive_git_and_docker_cleanup_are_denied(self):
        self.assert_denied("git reset --hard HEAD~1")
        self.assert_denied("git clean -fdx")
        self.assert_denied("docker system prune --volumes")

    def test_apply_patch_deletion_is_layered(self):
        update = "*** Begin Patch\n*** Update File: README.md\n@@\n-old\n+new\n*** End Patch"
        delete = "*** Begin Patch\n*** Delete File: notes.txt\n*** End Patch"
        protected = "*** Begin Patch\n*** Delete File: .codex/config.toml\n*** End Patch"
        self.assertEqual(guard.classify_tool_call("apply_patch", update).level, guard.LOW)
        self.assertEqual(guard.classify_tool_call("apply_patch", delete).level, guard.CONFIRM)
        self.assertEqual(guard.classify_tool_call("apply_patch", protected).level, guard.HIGH)

    def test_fingerprint_binds_the_exact_tool_call(self):
        payload = {
            "session_id": "session-1",
            "turn_id": "turn-1",
            "tool_use_id": "tool-1",
            "tool_name": "Bash",
            "cwd": "/tmp/project",
        }
        first = guard.approval_fingerprint(payload, "rm local-file.txt")
        self.assertEqual(first, guard.approval_fingerprint(payload, "rm local-file.txt"))
        self.assertNotEqual(first, guard.approval_fingerprint(payload, "rm /tmp/other.txt"))
        self.assertNotEqual(first, guard.approval_fingerprint(payload, "rm  local-file.txt"))
        changed = dict(payload, tool_use_id="tool-2")
        self.assertNotEqual(first, guard.approval_fingerprint(changed, "rm local-file.txt"))

    def _run_main(self, payload, approval=None):
        output = io.StringIO()
        approval_patch = patch.object(guard, "request_approval_once", return_value=approval)
        with patch.object(guard.sys, "stdin", io.StringIO(json.dumps(payload))), \
             patch.object(guard.sys, "stdout", output), approval_patch as prompt:
            result = guard.main()
        return result, json.loads(output.getvalue()), prompt

    def _run_raw_main(self, raw):
        output = io.StringIO()
        with patch.object(guard.sys, "stdin", io.StringIO(raw)), \
             patch.object(guard.sys, "stdout", output):
            result = guard.main()
        return result, json.loads(output.getvalue())

    def test_medium_risk_can_be_allowed_once_with_identical_input(self):
        command = "rm local-file.txt"
        payload = {
            "session_id": "session-1",
            "turn_id": "turn-1",
            "tool_use_id": "tool-1",
            "tool_name": "Bash",
            "cwd": "/tmp/project",
            "tool_input": {"command": command},
        }
        result, output, prompt = self._run_main(payload, approval=True)
        self.assertEqual(result, 0)
        specific = output["hookSpecificOutput"]
        self.assertEqual(specific["permissionDecision"], "allow")
        self.assertEqual(specific["updatedInput"], {"command": command})
        request = prompt.call_args.args[0]
        self.assertEqual(request["session_id"], "session-1")
        self.assertEqual(request["tool_use_id"], "tool-1")

    def test_medium_risk_fails_closed_without_binding_or_approval(self):
        payload = {
            "tool_name": "Bash",
            "tool_input": {"command": "rm local-file.txt"},
        }
        _, output, prompt = self._run_main(payload, approval=True)
        self.assertEqual(output["hookSpecificOutput"]["permissionDecision"], "deny")
        prompt.assert_not_called()

        payload.update({
            "session_id": "session-1",
            "turn_id": "turn-1",
            "tool_use_id": "tool-1",
            "cwd": "/tmp/project",
        })
        _, output, prompt = self._run_main(payload, approval=False)
        self.assertEqual(output["hookSpecificOutput"]["permissionDecision"], "deny")
        prompt.assert_called_once()

    def test_oversized_medium_risk_input_fails_closed(self):
        command = "rm local-file.txt # " + ("x" * guard.MAX_COMMAND_DISPLAY)
        payload = {
            "session_id": "session-1",
            "turn_id": "turn-1",
            "tool_use_id": "tool-1",
            "tool_name": "Bash",
            "cwd": "/tmp/project",
            "tool_input": {"command": command},
        }
        _, output, prompt = self._run_main(payload, approval=True)
        self.assertEqual(output["hookSpecificOutput"]["permissionDecision"], "deny")
        prompt.assert_not_called()

    def test_ambiguous_display_input_fails_closed(self):
        command = "rm /tmp/safe.txt \u202e hidden"
        payload = {
            "session_id": "session-1",
            "turn_id": "turn-1",
            "tool_use_id": "tool-1",
            "tool_name": "Bash",
            "cwd": "/tmp/project",
            "tool_input": {"command": command},
        }
        _, output, prompt = self._run_main(payload, approval=True)
        self.assertEqual(output["hookSpecificOutput"]["permissionDecision"], "deny")
        prompt.assert_not_called()

    def test_apply_patch_approval_returns_the_identical_patch(self):
        command = "*** Begin Patch\n*** Delete File: notes.txt\n*** End Patch"
        payload = {
            "session_id": "session-1",
            "turn_id": "turn-1",
            "tool_use_id": "tool-1",
            "tool_name": "apply_patch",
            "cwd": "/tmp/project",
            "tool_input": {"command": command},
        }
        _, output, prompt = self._run_main(payload, approval=True)
        specific = output["hookSpecificOutput"]
        self.assertEqual(specific["permissionDecision"], "allow")
        self.assertEqual(specific["updatedInput"], {"command": command})
        prompt.assert_called_once()

    def test_high_risk_never_opens_approval_ui(self):
        payload = {
            "session_id": "session-1",
            "turn_id": "turn-1",
            "tool_use_id": "tool-1",
            "tool_name": "Bash",
            "cwd": "/tmp/project",
            "tool_input": {"command": "format C:"},
        }
        _, output, prompt = self._run_main(payload, approval=True)
        self.assertEqual(output["hookSpecificOutput"]["permissionDecision"], "deny")
        prompt.assert_not_called()

    def test_malformed_hook_input_fails_closed(self):
        _, output = self._run_raw_main("not-json")
        self.assertEqual(output["hookSpecificOutput"]["permissionDecision"], "deny")

        _, output = self._run_raw_main(json.dumps(["not", "an", "object"]))
        self.assertEqual(output["hookSpecificOutput"]["permissionDecision"], "deny")

        _, output = self._run_raw_main(json.dumps({
            "tool_name": "Bash",
            "tool_input": {"command": 123},
        }))
        self.assertEqual(output["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_utf8_stdin_preserves_non_ascii_windows_paths(self):
        project = "\u5de5\u5177\u5f00\u53d1"
        corpus = "\u7f51\u7edc\u5c0f\u8bf4\u722c\u53d6"
        payload = {
            "session_id": "session-1",
            "turn_id": "turn-1",
            "tool_use_id": "tool-1",
            "tool_name": "Bash",
            "cwd": f"D:\\pythonPycharms\\{project}\\063{corpus}",
            "tool_input": {
                "command": f"rg -n test D:\\pythonPycharms\\{project}\\063{corpus}\\reader"
            },
        }
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        binary_stdin = type("BinaryStdin", (), {"buffer": io.BytesIO(encoded)})()
        output = io.StringIO()
        with patch.object(guard.sys, "stdin", binary_stdin), \
             patch.object(guard.sys, "stdout", output):
            result = guard.main()
        self.assertEqual(result, 0)
        self.assertEqual(output.getvalue(), "")

    def test_classification_exception_fails_closed(self):
        payload = {
            "tool_name": "Bash",
            "tool_input": {"command": "Get-Process"},
        }
        output = io.StringIO()
        with patch.object(guard.sys, "stdin", io.StringIO(json.dumps(payload))), \
             patch.object(guard.sys, "stdout", output), \
             patch.object(guard, "classify_tool_call", side_effect=RuntimeError("boom")):
            guard.main()
        parsed = json.loads(output.getvalue())
        self.assertEqual(parsed["hookSpecificOutput"]["permissionDecision"], "deny")


if __name__ == "__main__":
    unittest.main()
