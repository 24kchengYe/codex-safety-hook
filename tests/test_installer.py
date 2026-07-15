import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("installer", ROOT / "install.py")
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


class InstallerTests(unittest.TestCase):
    def test_install_preserves_other_hooks_and_avoids_duplicates(self):
        with tempfile.TemporaryDirectory() as temporary:
            codex_home = Path(temporary) / ".codex"
            codex_home.mkdir()
            hooks_json = codex_home / "hooks.json"
            hooks_json.write_text(json.dumps({
                "hooks": {
                    "SessionStart": [{"matcher": "startup", "hooks": []}],
                    "PreToolUse": [{
                        "matcher": "OtherTool",
                        "hooks": [{"type": "command", "command": "other-hook"}],
                    }],
                }
            }), encoding="utf-8")

            installer.install(codex_home)
            installer.install(codex_home)

            data = json.loads(hooks_json.read_text(encoding="utf-8"))
            self.assertIn("SessionStart", data["hooks"])
            entries = data["hooks"]["PreToolUse"]
            guard_entries = [entry for entry in entries if installer.is_guard_entry(entry)]
            self.assertEqual(len(guard_entries), 1)
            self.assertTrue((codex_home / "hooks" / installer.HOOK_FILENAME).is_file())
            self.assertTrue((codex_home / "hooks" / installer.HELPER_FILENAME).is_file())
            self.assertEqual(guard_entries[0]["matcher"], "Bash|apply_patch")
            self.assertEqual(
                guard_entries[0]["hooks"][0]["timeout"],
                installer.HOOK_TIMEOUT_SECONDS,
            )
            self.assertGreaterEqual(len(list(codex_home.glob("hooks.json.bak-*"))), 1)


if __name__ == "__main__":
    unittest.main()
