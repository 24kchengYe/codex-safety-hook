import importlib.util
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

    def test_safe_windows_process_and_formatting_commands(self):
        self.assert_allowed("Get-Process -Name Codex | Format-List")
        self.assert_allowed("Get-Date -Format o")
        self.assert_allowed("Stop-Process -Name Codex -Force")
        self.assert_allowed("taskkill /IM Codex.exe /F")

    def test_real_disk_formatting_is_denied(self):
        self.assert_denied("format C:")
        self.assert_denied("cmd /c format D:")
        self.assert_denied("Format-Volume -DriveLetter E")
        self.assert_denied("sudo diskutil eraseDisk APFS Empty /dev/disk9")

    def test_searching_for_dangerous_text_is_allowed(self):
        self.assert_allowed('rg -n "rm -rf" README.md')
        self.assert_denied('rg -n "needle" README.md; sudo rm -rf /tmp/example')

    def test_mac_home_and_system_paths_are_protected(self):
        with patch.object(guard, "HOME", "/Users/alice"), \
             patch.object(guard, "CODEX_HOME", "/Users/alice/.codex"), \
             patch.object(guard, "SSH_HOME", "/Users/alice/.ssh"):
            self.assert_denied("rm /Users/alice/Documents/data.txt")
            self.assert_denied("rm ~/.codex/config.toml")
            self.assert_denied("rm /etc/hosts")
            self.assert_allowed("rm /tmp/one-known-file.txt")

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
        self.assert_denied("sudo rm -rf /tmp/example")
        self.assert_denied("rmdir empty-directory")
        self.assert_denied("python3 -c \"import shutil; shutil.rmtree('/tmp/example')\"")
        self.assert_denied("node -e \"require('fs').rmSync('/tmp/example', {recursive:true})\"")
        self.assert_denied("bash -lc \"rm -rf /tmp/example\"")
        self.assert_denied("sudo bash -lc \"rm -rf /tmp/example\"")
        self.assert_denied("FOO=1 bash -lc \"rm -rf /tmp/example\"")
        self.assert_denied("sh -c 'rm -rf /tmp/example'")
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


if __name__ == "__main__":
    unittest.main()
