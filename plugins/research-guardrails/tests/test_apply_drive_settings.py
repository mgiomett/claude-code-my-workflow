"""
Unit tests for tools/apply_drive_settings.py (pure parts only; no real settings
file, no claude process).

    /usr/bin/python3 -m unittest plugins/research-guardrails/tests/test_apply_drive_settings.py -v
"""

import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "tools"))
import apply_drive_settings as ap  # noqa: E402

H = "/Users/tester"
LIVE = {
    "$schema": "https://json.schemastore.org/claude-code-settings.json",
    "permissions": {
        "allow": ["Bash", "Read(**)", "Edit(**)"],
        "deny": ["Read(~/.ssh/**)", "Edit(~/Library/**)", "Read(~/Library/Keychains/**)",
                 "Bash(sudo *)"],
        "ask": ["Bash(git merge *)"],
    },
    "hooks": {"PreCompact": [{"hooks": [{"type": "command", "command": "x"}]}],
              "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command",
                                                           "command": "other.py"}]}]},
    "theme": "dark",
}
CHILDREN = ["CloudStorage", "Preferences", "Application Support", "Group Containers",
            ".DS_Store", "Mobile Documents"]


class Build(unittest.TestCase):
    def setUp(self):
        self.new, self.owned = ap.build_settings(LIVE, CHILDREN, H, {})

    def test_old_rule_removed_everything_else_kept(self):
        d = self.new["permissions"]["deny"]
        self.assertNotIn("Edit(~/Library/**)", d)
        for r in ["Read(~/.ssh/**)", "Read(~/Library/Keychains/**)", "Bash(sudo *)"]:
            self.assertIn(r, d)
        self.assertEqual(self.new["permissions"]["allow"], LIVE["permissions"]["allow"])
        self.assertEqual(self.new["theme"], "dark")
        self.assertEqual(self.new["hooks"]["PreCompact"], LIVE["hooks"]["PreCompact"])

    def test_children_bare_and_recursive_plus_fixed_list(self):
        d = self.new["permissions"]["deny"]
        for c in ["Preferences", "Application Support", "Group Containers", ".DS_Store",
                  "Mobile Documents", "LaunchAgents", "texmf", "Java"]:
            self.assertIn("Edit(~/Library/%s)" % c, d, c)
            self.assertIn("Edit(~/Library/%s/**)" % c, d, c)
        self.assertFalse(any("CloudStorage" in r for r in d))

    def test_guard_store_and_asks(self):
        d, a = self.new["permissions"]["deny"], self.new["permissions"]["ask"]
        self.assertIn("Read(~/.claude/guardrails/**)", d)
        self.assertIn("Edit(~/.claude/guardrails/**)", d)
        for r in ap.CONNECTOR_ASK + ["Edit(~/.claude/settings.json)", "Bash(git merge *)"]:
            self.assertIn(r, a)
        self.assertEqual(self.new["permissions"]["defaultMode"], "default")

    def test_hook_wired_once_exec_form_fail_closed(self):
        pre = self.new["hooks"]["PreToolUse"]
        ours = [e for e in pre if ap.is_our_hook(e)]
        self.assertEqual(len(ours), 1)
        hk = ours[0]["hooks"][0]
        self.assertEqual(hk["command"], "/usr/bin/python3")
        self.assertEqual(hk["args"], ["-I", H + "/.claude/guardrails/bin/drive_guard.py"])
        self.assertEqual(hk["onFailure"], "block")
        self.assertIn("mcp__terminal__run_in_terminal", ours[0]["matcher"])
        self.assertTrue(any(e["hooks"][0]["command"] == "other.py" for e in pre))

    def test_idempotent(self):
        again, owned2 = ap.build_settings(self.new, CHILDREN, H, self.owned)
        self.assertEqual(again, self.new)
        self.assertEqual(sorted(owned2["deny"]), sorted(self.owned["deny"]))

    def test_rerun_drops_folders_that_disappeared(self):
        fewer = [c for c in CHILDREN if c != "Mobile Documents"]
        again, _ = ap.build_settings(self.new, fewer, H, self.owned)
        self.assertNotIn("Edit(~/Library/Mobile Documents/**)", again["permissions"]["deny"])

    def test_user_rule_that_equals_an_owned_one_is_not_claimed(self):
        live = json.loads(json.dumps(LIVE))
        live["permissions"]["deny"].append("Edit(~/Library/Preferences/**)")
        new, owned = ap.build_settings(live, CHILDREN, H, {})
        self.assertNotIn("Edit(~/Library/Preferences/**)", owned["deny"])
        self.assertEqual(new["permissions"]["deny"].count("Edit(~/Library/Preferences/**)"), 1)

    def test_structure_valid(self):
        self.assertEqual(ap.validate_structure(self.new), [])


class Escaping(unittest.TestCase):
    def test_specials(self):
        self.assertEqual(ap.gitignore_escape("a[1]*?"), r"a\[1\]\*\?")
        self.assertEqual(ap.gitignore_escape("!x"), r"\!x")
        self.assertEqual(ap.gitignore_escape("#x"), r"\#x")
        self.assertEqual(ap.gitignore_escape("x  "), "x\\ \\ ")
        self.assertEqual(ap.gitignore_escape("Application Support"), "Application Support")
        self.assertEqual(ap.gitignore_escape("Foo (1)"), "Foo (1)")


class Validation(unittest.TestCase):
    def test_catches_bad_values(self):
        bad = {"permissions": {"deny": ["ok(x)", 3], "defaultMode": "yolo"},
               "hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "x",
                                                    "args": [1], "onFailure": "maybe"}]}]}}
        probs = " ".join(ap.validate_structure(bad))
        for frag in ("deny", "defaultMode", "args", "onFailure"):
            self.assertIn(frag, probs)

    def test_detects_load_errors_in_stderr(self):
        self.assertTrue(ap.settings_load_problems(
            "These settings did not load, so nothing in them is in effect"))
        self.assertTrue(ap.settings_load_problems(
            "These settings entries were skipped; the rest of each source is in effect:"))
        self.assertFalse(ap.settings_load_problems("all good"))

    def test_parse_version(self):
        self.assertEqual(ap.parse_version("2.1.330 (Claude Code)"), (2, 1, 330))
        self.assertLess(ap.parse_version("2.1.247"), ap.MIN_VERSION)


class Safety(unittest.TestCase):
    def test_apply_refuses_without_a_terminal(self):
        script = os.path.join(os.path.dirname(HERE), "tools", "apply_drive_settings.py")
        p = subprocess.run(["/usr/bin/python3", script, "--apply"], capture_output=True,
                           text=True, timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 2)
        self.assertIn("interactive Terminal", p.stderr)


if __name__ == "__main__":
    unittest.main()
