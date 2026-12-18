"""
Unit tests for tools/drive_guard.py.

Run with the interpreter the hook uses:
    /usr/bin/python3 -m unittest plugins/research-guardrails/tests/test_drive_guard.py -v

Everything happens in a synthetic home folder under a temp directory, shaped like
the real one (two Drive accounts, a shortcut-target project behind .mirror-symlink,
an orphan account folder, Dropbox with top-level files, a ~/Dropbox symlink
chain). The dialog is a stub: no real dialog is shown and no real cloud folder is
touched.
"""

import fcntl
import json
import multiprocessing
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "tools"))
import drive_guard as dg  # noqa: E402

ACCT = "GoogleDrive-test@example.com"


class StubDialog:
    """Returns queued answers; records every call."""

    def __init__(self):
        self.answers = []
        self.calls = []

    def queue(self, button="Allow", text=None, gave_up=False):
        self.answers.append((button, text, gave_up))

    def __call__(self, title, body, prefill, give_up, allow_label):
        self.calls.append({"title": title, "body": body, "prefill": prefill,
                           "give_up": give_up, "allow_label": allow_label})
        if not self.answers:
            return {"button": "Don't allow", "text": "", "gaveUp": False}
        button, text, gave_up = self.answers.pop(0)
        if button == "Allow" and allow_label != "Allow":
            button = allow_label
        return {"button": button, "text": prefill if text is None else text,
                "gaveUp": gave_up}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="dg-home-"))
        self.home = self.tmp
        H = self.home
        self.cloud = os.path.join(H, "Library", "CloudStorage")
        self.gd = os.path.join(self.cloud, ACCT)
        self.mydrive = os.path.join(self.gd, "Il mio Drive")
        self.projects = os.path.join(self.mydrive, "Research", "Projects")
        self.bt = os.path.join(self.projects, "BankTaxes")
        self.dbx = os.path.join(self.cloud, "Dropbox")
        for d in [
            os.path.join(self.bt, "paper", "sections"), os.path.join(self.bt, ".git"),
            os.path.join(self.bt, ".claude"),
            os.path.join(self.mydrive, "Research2"),
            os.path.join(self.gd, ".shortcut-targets-by-id", "ID1", "PhD third project", "code"),
            os.path.join(self.gd, ".Trash"),
            os.path.join(self.gd, "Drive condivisi", "Team"),
            os.path.join(self.projects, "BankSpec"),
            os.path.join(self.dbx, "E-invoicing"),
            os.path.join(self.cloud, ACCT + " (01-01-22 00:00)", ".Il mio Drive"),
            os.path.join(self.cloud, "OneDrive-x", "docs"),
            os.path.join(H, "Library", "Preferences"),
            os.path.join(H, "Library", "Python"),
            os.path.join(H, "Documents", "proj"),
        ]:
            os.makedirs(d, exist_ok=True)
        open(os.path.join(self.mydrive, "tracker.xlsx"), "w").close()
        open(os.path.join(self.dbx, "root.tex"), "w").close()
        open(os.path.join(self.bt, "paper", "main.tex"), "w").close()
        open(os.path.join(self.mydrive, "Doc.gdoc"), "w").close()
        os.makedirs(os.path.join(self.gd, ".mirror-symlink"), exist_ok=True)
        os.symlink(os.path.join(self.gd, ".shortcut-targets-by-id", "ID1"),
                   os.path.join(self.gd, ".mirror-symlink", "ID1"))
        os.symlink(os.path.join(self.gd, ".mirror-symlink", "ID1", "PhD third project"),
                   os.path.join(self.projects, "BankSpec", "PhD third project"))
        os.symlink(self.dbx, os.path.join(H, "Dropbox (Personale)"))
        os.symlink(os.path.join(H, "Dropbox (Personale)"), os.path.join(H, "Dropbox"))
        os.symlink(os.path.join(H, "Library", "Preferences"),
                   os.path.join(self.bt, "paper", "prefs-link"))
        self.dialog = StubDialog()
        self.idle = False
        self.g = self.make_guard()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make_guard(self, **kw):
        return dg.Guard(self.home, dialog=self.dialog, idle_probe=lambda: self.idle,
                        user_name="tester", **kw)

    # helpers
    def file(self, path, cwd=None, mode="default", tool="Write", content="x", sid="s1"):
        ti = {"file_path": path, "content": content}
        if tool == "NotebookEdit":
            ti = {"notebook_path": path, "new_source": content}
        g = self.make_guard()
        d = g.decide({"tool_name": tool, "tool_input": ti, "cwd": cwd or self.home,
                      "permission_mode": mode, "session_id": sid})
        return d.kind if d else None

    def sh(self, command, cwd=None, mode="default", sid="s1"):
        g = self.make_guard()
        d = g.decide({"tool_name": "Bash", "tool_input": {"command": command},
                      "cwd": cwd or self.home, "permission_mode": mode, "session_id": sid})
        return d.kind if d else None

    def approve(self, folder, scope="recursive"):
        c = dg.Guard.canon(os.path.realpath(folder))
        self.g.update_store(lambda d: d["approvals"].append(
            {"path": c, "scope": scope, "display": folder, "approved_at": "t"}))


class FileTools(Base):
    def test_unapproved_dialog_then_deny_and_cooldown(self):
        self.dialog.queue("Don't allow")
        self.assertEqual(self.file(os.path.join(self.bt, "paper", "x.tex")), "deny")
        self.assertEqual(len(self.dialog.calls), 1)
        self.assertEqual(self.file(os.path.join(self.bt, "paper", "y.tex")), "deny")
        self.assertEqual(len(self.dialog.calls), 1, "cooldown must suppress a second dialog")

    def test_allow_records_project_folder_and_runs_freely(self):
        self.dialog.queue("Allow")
        target = os.path.join(self.bt, "paper", "sections", "s1.tex")
        self.assertEqual(self.file(target), "allow")
        self.assertEqual(os.path.realpath(self.dialog.calls[0]["prefill"].replace("~", self.home, 1)),
                         self.bt, "pre-fill should be the project folder holding .git")
        self.assertEqual(self.file(os.path.join(self.bt, "notes.md")), "allow")
        self.assertEqual(len(self.dialog.calls), 1)

    def test_session_folder_is_preferred_prefill(self):
        self.dialog.queue("Don't allow")
        self.file(os.path.join(self.bt, "paper", "sections", "a.tex"), cwd=self.projects)
        self.assertEqual(os.path.realpath(self.dialog.calls[0]["prefill"].replace("~", self.home, 1)),
                         self.projects)

    def test_sibling_and_prefix_collision_not_covered(self):
        self.approve(os.path.join(self.mydrive, "Research"))
        self.dialog.queue("Don't allow")
        self.assertEqual(self.file(os.path.join(self.mydrive, "Research2", "x")), "deny")
        self.assertEqual(len(self.dialog.calls), 1)

    def test_dotdot_escape(self):
        self.approve(self.bt)
        self.dialog.queue("Don't allow")
        p = os.path.join(self.bt, "..", "Other", "x.txt")
        os.makedirs(os.path.join(self.projects, "Other"), exist_ok=True)
        self.assertEqual(self.file(p), "deny")

    def test_symlink_into_library_denied(self):
        self.approve(self.bt)
        self.assertEqual(self.file(os.path.join(self.bt, "paper", "prefs-link", "p.plist")), "deny")

    def test_home_symlink_into_dropbox_root_offers_files_here(self):
        self.dialog.queue("Allow")
        self.assertEqual(self.file(os.path.join(self.home, "Dropbox", "root.tex")), "allow")
        self.assertEqual(self.dialog.calls[0]["allow_label"], "Allow files here")
        # files-here never covers a subfolder
        self.dialog.queue("Don't allow")
        self.assertEqual(self.file(os.path.join(self.dbx, "E-invoicing", "x")), "deny")

    def test_library_spellings_denied(self):
        self.assertEqual(self.file(os.path.join(self.home, "library", "preferences", "x")), "deny")
        self.assertEqual(self.file("/System/Volumes/Data" + self.home + "/Library/Python/x.pth"),
                         "deny")
        self.assertEqual(self.file(os.path.join(self.home, "Library", "NewThing", "x")), "deny")

    def test_stub_orphan_trash_unknown_provider_denied(self):
        self.approve(self.mydrive + "/Research")
        self.assertEqual(self.file(os.path.join(self.mydrive, "Doc.gdoc")), "deny")
        self.assertEqual(self.file(os.path.join(self.cloud, ACCT + " (01-01-22 00:00)",
                                                ".Il mio Drive", "x")), "deny")
        self.assertEqual(self.file(os.path.join(self.gd, ".Trash", "x")), "deny")
        self.assertEqual(self.file(os.path.join(self.cloud, "OneDrive-x", "docs", "x")), "deny")
        self.assertEqual(self.file(os.path.join(self.cloud, "stray.txt")), "deny")
        self.assertEqual(self.dialog.calls, [])

    def test_hard_link_denied(self):
        self.approve(self.bt)
        a = os.path.join(self.bt, "a.txt")
        open(a, "w").close()
        os.link(a, os.path.join(self.bt, "b.txt"))
        self.assertEqual(self.file(a), "deny")

    def test_notebook_path(self):
        self.dialog.queue("Don't allow")
        self.assertEqual(self.file(os.path.join(self.bt, "n.ipynb"), tool="NotebookEdit"), "deny")
        self.assertEqual(len(self.dialog.calls), 1)

    def test_disable_all_hooks_denied_anywhere(self):
        self.assertEqual(self.file(os.path.join(self.home, "Documents", "proj", ".claude",
                                                "settings.local.json"),
                                   content='{"disableAllHooks": true}'), "deny")

    def test_dot_component_asks_and_denies_in_bypass(self):
        self.approve(self.bt)
        self.assertEqual(self.file(os.path.join(self.bt, ".claude", "t.json")), "ask")
        self.assertEqual(self.file(os.path.join(self.bt, ".Rprofile")), "ask")
        self.assertEqual(self.file(os.path.join(self.bt, ".git", "hooks", "x"),
                                   mode="bypassPermissions"), "deny")

    def test_invalid_entries(self):
        # a root entered, then a non-ancestor: both invalid -> deny, two showings
        self.dialog.queue("Allow", text="~/Library/CloudStorage/" + ACCT + "/Il mio Drive")
        self.dialog.queue("Allow", text=self.mydrive.replace(self.home, "~") + "/Research2")
        self.assertEqual(self.file(os.path.join(self.bt, "x.tex")), "deny")
        self.assertEqual(len(self.dialog.calls), 2)
        self.assertIn("⚠", self.dialog.calls[1]["body"])

    def test_shortcut_project_approved_as_whole(self):
        self.dialog.queue("Allow")
        via = os.path.join(self.projects, "BankSpec", "PhD third project", "code", "a.R")
        self.assertEqual(self.file(via, cwd=os.path.join(self.projects, "BankSpec")), "allow")
        pre = self.dialog.calls[0]["prefill"]
        self.assertTrue(pre.endswith("ID1/PhD third project"), pre)
        self.assertIn("shared", self.dialog.calls[0]["body"])
        self.assertEqual(self.file(os.path.join(self.gd, ".shortcut-targets-by-id", "ID1",
                                                "PhD third project", "new.txt")), "allow")

    def test_plan_mode_idle_and_fatigue(self):
        t = os.path.join(self.bt, "x.tex")
        self.assertEqual(self.file(t, mode="plan"), "deny")
        self.idle = True
        self.assertEqual(self.file(t), "deny")
        self.idle = False
        self.assertEqual(self.dialog.calls, [])
        for i in range(dg.FATIGUE_MAX_PER_HOUR):
            self.dialog.answers.append(("x", "", True))            # time-out: no cooldown
            self.file(os.path.join(self.bt, "f%d" % i, "x"))
        n = len(self.dialog.calls)
        self.assertEqual(self.file(os.path.join(self.bt, "g", "x")), "deny")
        self.assertEqual(len(self.dialog.calls), n, "cap reached: no further dialog")

    def test_timeout_sets_no_cooldown(self):
        self.dialog.answers.append(("", "", True))
        self.file(os.path.join(self.bt, "x"))
        self.dialog.queue("Don't allow")
        self.file(os.path.join(self.bt, "y"))
        self.assertEqual(len(self.dialog.calls), 2)

    def test_give_up_respects_budget(self):
        self.dialog.queue("Don't allow")
        g = self.make_guard(budget=40)
        g.decide({"tool_name": "Write", "tool_input": {"file_path": os.path.join(self.bt, "x")},
                  "cwd": self.home, "permission_mode": "default", "session_id": "s"})
        self.assertLessEqual(self.dialog.calls[0]["give_up"], 35)

    def test_corrupt_store_counts_as_empty(self):
        os.makedirs(self.g.guard_dir, exist_ok=True)
        with open(self.g.store_path, "w") as fh:
            fh.write("{not json")
        self.dialog.queue("Don't allow")
        self.assertEqual(self.file(os.path.join(self.bt, "x")), "deny")
        self.assertEqual(len(self.dialog.calls), 1)

    def test_non_cloud_untouched(self):
        self.assertIsNone(self.file(os.path.join(self.home, "Documents", "proj", "a.py")))


class Shell(Base):
    def test_read_only_in_unapproved_cloud_folder(self):
        for c in ["ls -la", "grep -n foo paper/main.tex", "git log --oneline -5",
                  "cat paper/main.tex | head -3", "find . -name '*.tex'", "git branch -a"]:
            self.assertIsNone(self.sh(c, cwd=self.bt), c)
        self.assertEqual(self.dialog.calls, [])

    def test_writing_commands_in_unapproved_folder_need_dialog(self):
        for c in ["latexmk paper/main.tex", "git status", "git checkout main",
                  'echo "$(Rscript make.R)"', "find . -fprint out.txt",
                  "grep --save-config x", "python3 - <<EOF\nprint(1)\nEOF",
                  "( cd /tmp ); make"]:
            self.dialog.queue("Don't allow")
            self.assertEqual(self.sh(c, cwd=self.bt, sid=c), "deny", c)
            # clear cooldown between cases
            self.g.update_store(lambda d: d["cooldowns"].clear())
        self.assertEqual(len(self.dialog.calls), 8)

    def test_bash_never_allow(self):
        self.approve(self.bt)
        for c in ["latexmk paper/main.tex", "rm -f *.aux", "echo hi > f.txt",
                  "git add paper/main.tex && git commit -m x"]:
            self.assertIsNone(self.sh(c, cwd=self.bt), c)
        self.dialog.queue("Allow")
        self.assertIsNone(self.sh("echo hi > x.txt", cwd=os.path.join(self.mydrive, "Research2")))

    def test_cd_into_unapproved_folder_is_tracked(self):
        self.dialog.queue("Don't allow")
        self.assertEqual(self.sh('cd "%s" && echo hi > t.txt' % self.bt), "deny")
        self.assertEqual(len(self.dialog.calls), 1)

    def test_variable_and_mv_source(self):
        self.dialog.queue("Don't allow")
        self.assertEqual(self.sh('OUT="%s"; cp a.csv "$OUT/"' % self.bt,
                                 cwd=os.path.join(self.home, "Documents", "proj")), "deny")
        self.g.update_store(lambda d: d["cooldowns"].clear())
        self.dialog.queue("Don't allow")
        self.assertEqual(self.sh('mv "%s/paper/main.tex" /tmp/' % self.bt,
                                 cwd=os.path.join(self.home, "Documents")), "deny")
        self.assertEqual(len(self.dialog.calls), 2)

    def test_reads_from_non_cloud_session_only_ask(self):
        proj = os.path.join(self.home, "Documents", "proj")
        self.assertEqual(self.sh('pdftotext "%s/paper/main.tex" /tmp/x.txt' % self.bt, cwd=proj),
                         "ask")
        self.assertEqual(self.sh('cp "%s/paper/main.tex" ./' % self.bt, cwd=proj), "ask")
        self.assertIsNone(self.sh('cat "%s/paper/main.tex"' % self.bt, cwd=proj))
        self.assertEqual(self.dialog.calls, [])
        self.assertEqual(self.g.load()["approvals"], [], "reads never grant anything")

    def test_heredoc_mentioning_cloud_from_outside_asks(self):
        proj = os.path.join(self.home, "Documents", "proj")
        cmd = "python3 - <<'EOF'\nopen('%s/x.txt','w').write('x')\nEOF" % self.bt
        self.assertEqual(self.sh(cmd, cwd=proj), "ask")

    def test_tar_and_clone_into_dropbox(self):
        proj = os.path.join(self.home, "Documents", "proj")
        self.assertIsNotNone(self.sh("tar czf ~/Dropbox/x.tgz .", cwd=proj))
        self.assertEqual(self.sh("git clone https://example.com/r.git ~/Dropbox/r", cwd=proj),
                         "deny", "creating a folder at the Dropbox top level is refused")

    def test_text_checks(self):
        self.approve(self.bt)
        self.assertEqual(self.sh("echo '{\"disableAllHooks\":true}' > .claude/settings.local.json",
                                 cwd=self.bt), "deny")
        self.assertEqual(self.sh("cat ~/.claude/settings.json"), "deny")
        self.assertEqual(self.sh("ls ~/.claude/guardrails"), "deny")
        self.assertEqual(self.sh("claude --bare -p hi"), "deny")
        self.assertEqual(self.sh("osascript -e 'tell application \"System Events\" to click'"),
                         "deny")
        self.assertIsNone(self.sh("git add .claude/settings.json",
                                  cwd=os.path.join(self.home, "Documents", "proj")))

    def test_two_unrelated_folders_denied(self):
        self.assertEqual(self.sh('touch "%s/Research2/x" "%s/E-invoicing/y"'
                                 % (self.mydrive, self.dbx)), "deny")
        self.assertEqual(self.dialog.calls, [])

    def test_tree_operations(self):
        self.approve(self.bt)
        self.assertIsNone(self.sh('mv paper/sections paper/sec2', cwd=self.bt))
        self.assertEqual(self.sh('rm -r "%s"' % self.dbx), "deny")
        self.assertEqual(self.sh('mv "%s/Research" "%s/R_old"' % (self.mydrive, self.mydrive)),
                         "deny")

    def test_library_writes_denied(self):
        self.assertEqual(self.sh("echo x > ~/Library/Preferences/p.plist"), "deny")
        self.assertEqual(self.sh("cp a.ttf ~/Library/Fonts/"), "deny")
        self.assertIsNone(self.sh("ls ~/Library/Preferences"))

    def test_dot_component_redirect_asks(self):
        self.approve(self.bt)
        self.assertEqual(self.sh("echo x >> .gitignore2 && echo y > .claude/notes", cwd=self.bt),
                         "ask")
        self.assertEqual(self.sh("echo y > .claude/notes", cwd=self.bt,
                                 mode="bypassPermissions"), "deny")

    def test_resolver_timeout_denies_cloud(self):
        g = self.make_guard(resolve_timeout=0.000001)
        d = g.decide({"tool_name": "Bash", "tool_input": {"command": "echo x > ~/Dropbox/a"},
                      "cwd": self.home, "permission_mode": "default", "session_id": "s"})
        self.assertEqual(d.kind, "deny")

    def test_glued_operators_are_split(self):
        # regression: shlex returned ");" as one token, so "(cd /tmp); make" was one segment
        segs = dg.Guard.segments_of("(cd /tmp); make && echo ok")
        self.assertEqual(segs, [["cd", "/tmp"], ["make"], ["echo", "ok"]])

    def test_leading_and_quoted_operator_redirects(self):
        # regression: a redirect at the start of a segment was taken as the command name
        self.assertEqual(self.sh("> ~/Library/Preferences/p echo x"), "deny")
        self.assertEqual(self.sh('echo "&&" > ~/Library/Preferences/p'), "deny")
        self.assertIsNone(self.sh("make 2>&1 | tail -5",
                                  cwd=os.path.join(self.home, "Documents", "proj")))

    def test_terminal_panel_tool_uses_shell_rules(self):
        g = self.make_guard()
        d = g.decide({"tool_name": "mcp__terminal__run_in_terminal",
                      "tool_input": {"command": "echo x > ~/Library/Preferences/p"},
                      "cwd": self.home, "permission_mode": "default", "session_id": "s"})
        self.assertEqual(d.kind, "deny")


BLOCK = ("deny", "ask")


class AdversarialFixture(Base):
    """Synthetic-home extras and helpers shared by the adversarial regression
    classes. It defines no tests, so subclasses don't re-run inherited ones."""

    def setUp(self):
        super().setUp()
        H = self.home
        self.ei = os.path.join(self.dbx, "E-invoicing")
        self.sub = os.path.join(self.ei, "sub")
        self.proj = os.path.join(H, "Documents", "proj")
        for d in [self.sub, os.path.join(self.dbx, "Other"), os.path.join(self.bt, ".git", "hooks"),
                  os.path.join(H, "Library", "LaunchAgents")]:
            os.makedirs(d, exist_ok=True)
        open(os.path.join(self.sub, "a.txt"), "w").close()
        os.symlink(self.sub, os.path.join(self.proj, "data"))
        os.symlink(os.path.join(H, "Library", "Preferences"), os.path.join(self.proj, "prefs"))

    def fresh(self):
        def m(d):
            d["approvals"], d["cooldowns"], d["dialogs"] = [], {}, {}
        self.g.update_store(m)
        self.dialog.calls.clear()
        self.dialog.answers.clear()

    def check(self, cases):
        for label, cmd, cwd, want, pre, mode in cases:
            self.fresh()
            if pre:
                pre()
            got = self.sh(cmd, cwd=cwd, mode=mode)
            ok = got in want if isinstance(want, tuple) else got == want
            self.assertTrue(ok, "%s: got %r, want %r  [%s]" % (label, got, want, cmd))


class Adversarial(AdversarialFixture):
    """Regression cases from the independent adversarial test (2026-11-26).
    Numbers refer to the findings in that report."""

    def test_heredoc_redirects_and_line_continuations(self):              # 1, 2, 5, 16
        P, bt = self.proj, self.bt
        ab = lambda: self.approve(bt)
        self.check([
            ("heredoc>cloud", "cat <<EOF > ~/Dropbox/E-invoicing/sub/f\nx\nEOF", P, "deny", None, "default"),
            ("heredoc>library", "cat <<'EOF' > ~/Library/NewDir/x.plist\nx\nEOF", P, "deny", None, "default"),
            ("heredoc>.git bypass", "cat <<'EOF' > .git/hooks/pre-commit\nx\nEOF", bt, "deny", ab,
             "bypassPermissions"),
            ("heredoc in unapproved cwd", "cat <<EOF > notes.md\nx\nEOF", self.sub, "deny", None, "default"),
            ("apostrophe>sibling", "cat > ../../Research2/n.md <<'EOF'\ntoday's notes\nEOF", bt, "deny",
             ab, "default"),
            ("apostrophe>library", "cat > ~/Library/NewDir/x <<'EOF'\nit's\nEOF", P, "deny", None, "default"),
            ("apostrophe>symlink", "cat > data/n.md <<'EOF'\nit's\nEOF", P, "deny", None, "default"),
            ("continuation cp", "cp report.pdf \\\n   ~/Dropbox/E-invoicing/sub/", P, "deny", None, "default"),
            ("continuation rm", "rm -rf \\\n~/Dropbox/E-invoicing/sub", P, "deny", None, "default"),
            ("continuation library", "cp evil.plist \\\n ~/Library/LaunchAgents/", P, "deny", None, "default"),
            ("quoted << hides nothing", 'grep -n "<<" script.sh\nrm -rf ~/Dropbox/E-invoicing/sub', P,
             "deny", None, "default"),
            ("spaced delimiter", "cat <<'E O F' > x\nbody\nE O F\nrm -rf ~/Dropbox/E-invoicing/sub", P,
             "deny", None, "default"),
        ])

    def test_file_tool_paths_are_literal(self):                            # 3
        for name in ("Report [final].docx", "Budget $X.xlsx", "notes {draft}.md", "why?.txt"):
            self.fresh()
            self.assertEqual(self.file(os.path.join(self.sub, name)), "deny", name)
            self.assertEqual(len(self.dialog.calls), 1, name)
        self.assertEqual(self.file(os.path.join(self.home, "Library", "New[1]", "x")), "deny")
        self.assertEqual(self.file("~tester/Dropbox/E-invoicing/sub/x"), "deny")

    def test_terminal_tool_cwd(self):                                      # 4
        for ti, want in [({"command": "make", "cwd": self.sub}, "deny"),
                         ({"command": "touch x", "cwd": "~/Library/LaunchAgents"}, "deny")]:
            self.fresh()
            g = self.make_guard()
            d = g.decide({"tool_name": "mcp__terminal__run_in_terminal", "tool_input": ti,
                          "cwd": self.proj, "permission_mode": "default", "session_id": "s"})
            self.assertEqual(d.kind if d else None, want, ti)

    def test_variables_globs_options(self):                                # 6, 7, 8, 9
        P, ei, sub, bt = self.proj, self.ei, self.sub, self.bt
        aei = lambda: self.approve(ei)
        ab = lambda: self.approve(bt)
        self.check([
            ("export var", 'export OUT=~/Dropbox/E-invoicing/sub; echo hi > "$OUT/x"', P, BLOCK, None, "default"),
            ("for var", 'for d in ~/Dropbox/E-invoicing; do echo x > "$d/f"; done', bt, BLOCK, ab, "default"),
            ("read var", 'read D <<< ~/Dropbox/E-invoicing/sub; echo x > "$D/f"', P, BLOCK, None, "default"),
            ("rm $PWD", 'rm -rf "$PWD"', ei, "deny", aei, "default"),
            ("rm ../*", "rm -rf ../*", ei, "deny", aei, "default"),
            ("rm ../Other/*", "rm -rf ../Other/*", ei, BLOCK, aei, "default"),
            ("glob via symlink", "rm -f data/*.txt", P, BLOCK, None, "default"),
            ("cp into sibling glob", "cp a.txt ../../Research2/*/", bt, BLOCK, ab, "default"),
            ("latexmk -outdir=", 'latexmk -outdir="%s/build" main.tex' % sub, P, BLOCK, None, "default"),
            ("quarto --output-dir=", 'quarto render x.qmd --output-dir="$HOME/Dropbox/E-invoicing/sub"', P,
             BLOCK, None, "default"),
            ("dd of=~", "dd if=/dev/zero of=~/Dropbox/E-invoicing/sub/z count=1", P, BLOCK, None, "default"),
            ("dd of=library", "dd if=a of=$HOME/Library/NewDir/x", P, "deny", None, "default"),
            ("make DESTDIR", 'make install DESTDIR="$HOME/Dropbox/E-invoicing/sub"', P, BLOCK, None, "default"),
            ("git --work-tree", 'git --work-tree="$HOME/Dropbox/E-invoicing/sub" checkout -- .', P, BLOCK,
             None, "default"),
            ("sort -uo", "sort -uo list.txt list.txt", sub, "deny", None, "default"),
            ("sort --outp=", "sort --outp=list.txt list.txt", sub, "deny", None, "default"),
            ("tree -ao", "tree -ao out.txt", sub, "deny", None, "default"),
            ("file -bC", "file -bC x", sub, "deny", None, "default"),
            ("curl -sSLo lib", "curl -sSLo ~/Library/LaunchAgents/x.plist https://x/y", P, "deny", None, "default"),
            ("wget -qO lib", "wget -qO ~/Library/LaunchAgents/x.plist https://x/y", P, "deny", None, "default"),
            ("sort -uo lib", "sort -uo ~/Library/NewDir/x in", P, "deny", None, "default"),
            ("rsync trailing opt", "rsync -a src/ ~/Library/LaunchAgents/ --exclude .DS_Store", P, "deny",
             None, "default"),
            ("assign prefix", "GIT_EXTERNAL_DIFF=./x.sh git diff", sub, "deny", None, "default"),
            ("git -c", "git -c diff.external=./x.sh diff", sub, "deny", None, "default"),
            ("tree -R", "tree -R -H . -L 1", sub, "deny", None, "default"),
        ])

    def test_cloud_session_operands_and_wrappers(self):                    # 10, 11, 12
        P, bt = self.proj, self.bt
        ab = lambda: self.approve(bt)
        self.check([
            ("Rscript root file", "Rscript make.R ~/Dropbox/out.csv", bt, BLOCK, ab, "default"),
            ("curl root file", "curl -sSLo ~/Dropbox/f.bin https://x/y", bt, BLOCK, ab, "default"),
            ("nice -n rm", "nice -n 5 rm -rf ~/Dropbox/E-invoicing", bt, "deny", ab, "default"),
            ("brace group cd", "{ cd ~/Dropbox/E-invoicing; make; }", bt, BLOCK, ab, "default"),
            ("if cd", "if cd ~/Dropbox/E-invoicing; then make; fi", bt, BLOCK, ab, "default"),
            ("ln then write", "ln -s ~/Dropbox/E-invoicing l && echo x > l/f", bt, BLOCK, ab, "default"),
            ("bash -c", "bash -c 'echo x > ~/Dropbox/E-invoicing/sub/f'", P, BLOCK, None, "default"),
            ("sh -c abs", "sh -c 'touch %s/f'" % self.sub, P, BLOCK, None, "default"),
            ("eval", 'eval "echo x > ~/Dropbox/E-invoicing/sub/f"', P, BLOCK, None, "default"),
            ("bash <<<", "bash <<< 'echo x > ~/Dropbox/E-invoicing/sub/f'", P, BLOCK, None, "default"),
            ("Rscript -e", "Rscript -e 'writeLines(\"x\", \"%s/o.txt\")'" % self.sub, P, BLOCK, None, "default"),
            ("python3 -c", "python3 -c \"open('%s/o.txt','w').write('x')\"" % self.sub, P, BLOCK, None,
             "default"),
            ("find | xargs rm", "find ~/Dropbox/E-invoicing/sub -name '*.txt' | xargs rm -f", P, BLOCK, None,
             "default"),
            ("echo | xargs rm -rf", "echo ~/Dropbox/E-invoicing | xargs rm -rf", P, "deny", None, "default"),
        ])

    def test_dot_folders_files_here_physical_dotdot(self):                 # 13, 14, 15
        P, bt = self.proj, self.bt
        ab = lambda: self.approve(bt)
        self.check([
            ("cd $() then .git bypass", 'cd "$(git rev-parse --show-toplevel)" && echo x > .git/hooks/pre-commit',
             bt, "deny", ab, "bypassPermissions"),
            ("cd .git/hooks bypass", "cd .git/hooks && rm -f *", bt, "deny", ab, "bypassPermissions"),
            ("gen into .githooks bypass", "python3 gen.py .githooks/pre-commit", bt, "deny", ab,
             "bypassPermissions"),
            ("symlink/.. to cloud", "echo x > data/../f", P, "deny", None, "default"),
            ("symlink/.. to library", "echo x > prefs/../LaunchAgents/evil.plist", P, "deny", None, "default"),
            ("ln into library", "ln -s ~/Library/LaunchAgents la && echo x > la/evil.plist", P, "deny", None,
             "default"),
        ])
        # dialog Allow, then a dot-file write still asks (13)
        self.fresh()
        self.dialog.queue("Allow")
        self.assertEqual(self.sh("echo x > .Rprofile", cwd=bt), "ask")
        # a files-here approval never covers directories or links (14)
        self.fresh()
        self.approve(self.dbx, scope="files-here")
        self.assertEqual(self.sh("mkdir ~/Dropbox/NewTop"), "deny")
        self.assertEqual(self.sh("ln -s /tmp ~/Dropbox/tmplink"), "deny")
        self.fresh()
        self.dialog.queue("Allow")
        self.assertEqual(self.sh("mkdir -p ~/Dropbox/NewTop2"), "deny")
        self.assertEqual(self.dialog.calls, [])

    def test_text_checks_tightened(self):                                  # 18
        for c in ['cat "$HOME"/.claude/settings.json', "cat ~//.claude/settings.json",
                  "/opt/homebrew/bin/claude --bare -p hi", "claude --setting-sources project",
                  "CLAUDE_CONFIG_DIR=/tmp/c claude"]:
            self.assertEqual(self.sh(c), "deny", c)
        self.assertEqual(self.file(os.path.join(self.proj, ".claude", "settings.local.json"),
                                   content='{"\\u0064isableAllHooks": true}'), "deny")
        self.assertIsNone(self.sh("grep -n drive-approvals tools/drive_guard.py", cwd=self.proj))

    def test_files_here_only_for_my_drive_and_dropbox(self):               # 19
        for p in [os.path.join(self.gd, "Drive condivisi", "x.txt"),
                  os.path.join(self.gd, ".shortcut-targets-by-id", "ID1", "x.txt")]:
            self.fresh()
            self.dialog.queue("Allow")
            self.assertEqual(self.file(p), "deny", p)
            self.assertEqual(self.dialog.calls, [], p)

    def test_no_over_blocking(self):                                       # 20, 21, 22
        P, bt, ei = self.proj, self.bt, self.ei
        aei = lambda: self.approve(ei)
        ab = lambda: self.approve(bt)
        self.check([
            ("cp into approved folder", "cp a.pdf ~/Dropbox/E-invoicing/", P, None, aei, "default"),
            ("mv into approved folder", "mv a.pdf ~/Dropbox/E-invoicing/", P, None, aei, "default"),
            ("cp into approved bt", 'cp a.pdf "%s/"' % bt, P, None, ab, "default"),
            ("find -delete in approved", "find . -name '*.aux' -delete", bt, None, ab, "default"),
            ("heredoc data naming Dropbox", "cat > notes.md <<'EOF'\nsee ~/Dropbox/Other\nEOF", P, None,
             None, "default"),
            ("comment is not code", "make # writes ~/Dropbox/x later", P, None, None, "default"),
            ("echo 2 > f is not an fd", "echo 2 > out.txt", P, None, None, "default"),
            ("rm *.aux in approved", "rm -f *.aux", bt, None, ab, "default"),
            ("touch -r reads", 'touch -r "%s/paper/main.tex" local' % bt, P, "ask", None, "default"),
            ("two folders", "touch paper/x ../BankSpec/y", bt, "deny", None, "default"),
        ])
        self.fresh()
        self.sh('touch -r "%s/paper/main.tex" local' % bt, cwd=P)
        self.assertEqual(self.dialog.calls, [], "reading a reference file never opens the dialog")
        self.fresh()
        self.sh("touch paper/x ../BankSpec/y", cwd=bt)
        self.assertEqual(self.dialog.calls, [], "two folders: refused without a dialog")

    def test_huge_input_is_fast(self):
        t0 = time.time()
        self.sh("echo " + "a" * 1000000, cwd=self.proj)
        self.assertLess(time.time() - t0, 20)


class Adversarial2(AdversarialFixture):
    """Regression cases from the second adversarial pass (2026-12-01); numbers refer
    to .work/drive-guard/adversarial-2/REPORT.md."""

    def setUp(self):
        super().setUp()
        os.symlink(os.path.join(self.home, "Documents"), os.path.join(self.sub, "outlink"))
        open(os.path.join(self.proj, "a.pdf"), "w").close()
        os.symlink(os.path.join(self.proj, "a.pdf"), os.path.join(self.sub, "filelink"))
        os.makedirs(os.path.join(self.bt, "paper2"), exist_ok=True)

    def test_hidden_targets(self):                                         # 1, 2, 3, 7, 8, 9, 10
        P, bt = self.proj, self.bt
        ab = lambda: self.approve(bt)
        self.check([
            ("echo | sh", "echo 'cp evil.plist ~/Library/LaunchAgents/' | sh", P, "deny", None, "default"),
            ("printf | bash", "printf '%s\\n' 'cp evil.plist ~/Library/LaunchAgents/' | bash", P, "deny",
             None, "default"),
            ("echo | bash cloud", 'echo "touch ~/Dropbox/E-invoicing/sub/x" | bash', P, "deny", None,
             "default"),
            ("echo | sh sibling", "echo 'rm -rf ../BankSpec' | sh", bt, "deny", ab, "default"),
            ("${HOME:?}", 'echo x > "${HOME:?}/Library/LaunchAgents/evil.plist"', P, "deny", None, "default"),
            ("${HOME%/}", 'cp evil.plist "${HOME%/}/Library/LaunchAgents/"', P, "deny", None, "default"),
            ("${HOME:?} cloud", 'rm -rf "${HOME:?}/Dropbox/E-invoicing/sub"', P, "deny", None, "default"),
            ("${D:-default}", 'cp evil.plist "${D:-$HOME/Library/LaunchAgents}/"', P, "deny", None,
             "default"),
            ("$(pwd)/..", 'touch "$(pwd)/../BankSpec/x"', bt, "deny", ab, "default"),
            ("`pwd`/..", "touch `pwd`/../BankSpec/x", bt, "deny", ab, "default"),
            ("$ROOT/..", 'ROOT=$(git rev-parse --show-toplevel); echo x > "$ROOT/../BankSpec/x"', bt,
             BLOCK, ab, "default"),
            ("OUT=$(echo lib)", 'OUT=$(echo ~/Library/LaunchAgents); cp evil.plist "$OUT/"', P, "deny",
             None, "default"),
            ("time -p", "time -p cp evil.plist ~/Library/LaunchAgents/", P, "deny", None, "default"),
            ("arch", "arch -arm64 cp evil.plist ~/Library/LaunchAgents/", P, "deny", None, "default"),
            ("flock", "flock /tmp/l cp evil.plist ~/Library/LaunchAgents/", P, "deny", None, "default"),
            ("function", "function f { cp evil.plist ~/Library/LaunchAgents/; }; f", P, "deny", None,
             "default"),
            ("env -C lib", "env -C ~/Library/LaunchAgents touch evil.plist", P, "deny", None, "default"),
            ("env -C cloud", "env -C ~/Dropbox/E-invoicing/sub touch x", P, "deny", None, "default"),
            ("env -C sibling", "env -C ../BankSpec touch x", bt, "deny", ab, "default"),
            ("GIT_WORK_TREE=", "GIT_WORK_TREE=$HOME/Dropbox/E-invoicing/sub git checkout -- .", P, "deny",
             None, "default"),
            ("git archive --output", "git archive --output=$HOME/Dropbox/E-invoicing/sub/r.zip HEAD", P,
             "deny", None, "default"),
            ("git diff --output lib", "git diff --output=$HOME/Library/LaunchAgents/evil.plist", P, "deny",
             None, "default"),
            ("bash - heredoc", "bash - <<'EOF'\nrm -rf ../BankSpec\nEOF", bt, "deny", ab, "default"),
            ("bash -s heredoc", "bash -s -- x <<'EOF'\nrm -rf ../BankSpec\nEOF", bt, "deny", ab, "default"),
            ("source stdin", "source /dev/stdin <<'EOF'\nrm -rf ../BankSpec\nEOF", bt, "deny", ab,
             "default"),
            ("bash -c --", "bash -c -- 'rm -rf ../BankSpec'", bt, "deny", ab, "default"),
            ("unquoted heredoc $()", "cat > notes.md <<EOF\n$(rm -rf ~/Dropbox/E-invoicing/sub)\nEOF", P,
             "deny", None, "default"),
        ])

    def test_globs_links_variables_programs(self):                         # 4, 5, 6, 11, 12, 15
        P, bt = self.proj, self.bt
        ab = lambda: self.approve(bt)
        fh = lambda: self.approve(self.dbx, scope="files-here")
        self.check([
            ("brace into subfolders", "cp a.pdf ~/Dropbox/{E-invoicing,Other}/", P, "deny", fh, "default"),
            ("glob dir dest", "cp a.pdf ~/Dropbox/*/", P, "deny", fh, "default"),
            ("glob dir rm", "rm -f ~/Dropbox/*/*.pdf", P, "deny", fh, "default"),
            ("glob touch", "touch ~/Dropbox/*/x", P, "deny", fh, "default"),
            ("find -exec mv", "find . -name '*.pdf' -exec mv {} ../BankSpec/ \\;", bt, "deny", ab, "default"),
            ("find -exec cp lib", "find . -name '*.plist' -exec cp {} ~/Library/LaunchAgents/ \\;", P,
             "deny", None, "default"),
            ("find -L lib", "find -L ~/Library/LaunchAgents -name '*.plist' -delete", P, "deny", None,
             "default"),
            ("rm link in cloud", "rm ~/Dropbox/E-invoicing/sub/outlink", P, "deny", None, "default"),
            ("unlink file link", "unlink ~/Dropbox/E-invoicing/sub/filelink", P, "deny", None, "default"),
            ("mv link out", "mv ~/Dropbox/E-invoicing/sub/filelink /tmp/", P, "deny", None, "default"),
            ("+= append", 'D=~/Dropbox; D+=/E-invoicing/sub; touch "$D/x"', P, "deny", None, "default"),
            ("long for list", 'for d in a b c d e f g h i ~/Dropbox/E-invoicing/sub; do touch "$d/x"; done',
             P, "deny", None, "default"),
            ("awk print >", "awk '{print > \"%s/x.csv\"}' in.csv" % self.sub, P, "deny", None, "default"),
            ("awk > lib", "awk '{print > \"%s/Library/LaunchAgents/e.plist\"}' in.txt" % self.home, P,
             "deny", None, "default"),
            ("awk > sibling", "awk '{print > \"../BankSpec/x\"}' notes.md", bt, "deny", ab, "default"),
            ("sed w lib", "sed -n 'w %s/Library/LaunchAgents/e.plist' in.txt" % self.home, P, "deny", None,
             "default"),
            ("install -d", "install -d ~/Library/LaunchAgents/newdir", P, "deny", None, "default"),
            ("ln one arg", "ln -s ~/Library/LaunchAgents && cp evil.plist LaunchAgents/", P, "deny", None,
             "default"),
            ("rsync --info", "rsync -a src/ ~/Library/LaunchAgents/ --info progress2", P, "deny", None,
             "default"),
            ("[[ ]] redirect", "[[ -n x ]] > ~/Library/LaunchAgents/evil.plist", P, "deny", None, "default"),
            ("arithmetic <<", "(( n = 1 << 2 ))\nrm -rf ../BankSpec", bt, "deny", ab, "default"),
            ("sort --o=", "sort --o=$HOME/Library/LaunchAgents/x in.txt", P, "deny", None, "default"),
            ("~+", "rm -rf ~+/../BankSpec", bt, "deny", ab, "default"),
            ("rm $PWD/.", 'rm -rf "$PWD"/.', bt, BLOCK + (None,), ab, "default"),
            ("git config fsmonitor", "git config core.fsmonitor ./x.sh", bt, "ask", ab, "default"),
            ("zsh >!", "echo x >! ~/Library/LaunchAgents/evil.plist", P, "deny", None, "default"),
        ])

    def test_git_readonly_and_bypass(self):                                # 13, 14
        sub = self.sub
        self.check([
            ("git diff unapproved", "git diff", sub, "deny", None, "default"),
            ("git describe --dirty", "git describe --always --dirty", sub, "deny", None, "default"),
            ("git ls-files -m", "git ls-files -m", sub, "deny", None, "default"),
            ("git log still free", "git log --oneline -5", sub, None, None, "default"),
            ("unknown-role cloud operand, bypass", "Rscript make.R ~/Dropbox/E-invoicing/sub/out.csv",
             self.proj, "deny", None, "bypassPermissions"),
            ("read source, bypass", 'cp "%s/a.txt" ./' % sub, self.proj, "ask", None, "bypassPermissions"),
        ])

    def test_text_and_file_checks(self):                                   # 16, 17, 18
        for c in ["cd ~/.claude && sed -i '' 's/a/b/' settings.json", "cat ~/.claude/./settings.json",
                  "sed -n p ~/.claude/setting*.json", "npx @anthropic-ai/claude-code --bare -p hi",
                  "$(which claude) --bare -p hi",
                  "osascript -e 'tell application \"System Events\" to key code 36'",
                  "osascript -e 'tell application \"System Events\" to perform action \"AXPress\"'",
                  "cliclick c:600,400"]:
            self.assertEqual(self.sh(c), "deny", c)
        self.assertEqual(self.file(os.path.join(self.proj, ".claude", "settings.local.json"),
                                   content='{"disable\\u0041llHooks": true}'), "deny")
        self.assertEqual(self.file(os.path.join(self.home, ".claude", "guardrails",
                                                "drive-approvals.json")), "deny")
        self.assertEqual(self.file(os.path.join(self.home, ".claude", "settings.json")), "ask")
        os.makedirs(os.path.join(self.home, ".claude", "guardrails"), exist_ok=True)
        os.symlink(os.path.join(self.home, ".claude"), os.path.join(self.proj, "c"))
        self.assertEqual(self.file(os.path.join(self.proj, "c", "guardrails", "x")), "deny")

    def test_fail_safe(self):                                              # 19
        g = self.make_guard()
        t0 = time.time()
        d = g.decide({"tool_name": "Bash", "tool_input": {"command": "a=x; touch data/" + "$a" * 1200},
                      "cwd": self.proj, "permission_mode": "default", "session_id": "s"})
        self.assertIn(d.kind if d else None, BLOCK)
        self.assertLess(time.time() - t0, 30)
        self.assertIsNone(g.decide({"tool_name": "Write", "tool_input": ["x"], "cwd": self.proj}))
        t0 = time.time()
        self.sh("claude " * 8000, cwd=self.proj)
        self.assertLess(time.time() - t0, 10, "text checks must be linear")

    def test_pass2_over_blocks_fixed(self):
        P, bt = self.proj, self.bt
        ab = lambda: self.approve(bt)
        msg = "fix: deny writes under ~/Library/LaunchAgents and ~/Dropbox roots"
        self.check([
            ("find | xargs rm in approved", "find . -name '*.aux' | xargs rm -f", bt, None, ab, "default"),
            ("find -print0 | xargs -0", "find . -name '*.aux' -print0 | xargs -0 rm -f", bt, None, ab,
             "default"),
            ("commit -F - heredoc", "git commit -F - <<'EOF'\n%s\nEOF" % msg, bt, None, ab, "default"),
            ("commit -m $(cat heredoc)", "git commit -m \"$(cat <<'EOF'\n%s\nEOF\n)\"" % msg, bt, None, ab,
             "default"),
            ("commit -m $(cat) non-cloud", "git commit -m \"$(cat <<'EOF'\n%s\nEOF\n)\"" % msg, P, None,
             None, "default"),
            ("gh pr body", "gh pr create --body-file - <<'EOF'\n%s\nEOF" % msg, P, None, None, "default"),
            ("git add .gitignore", "git add .gitignore", bt, None, ab, "default"),
            ("commit msg with dot", "git commit -m '.gitignore: ignore build'", bt, None, ab, "default"),
            ("git add .", "git add . && git commit -m x", bt, None, ab, "default"),
            ("cp -R build/.", 'cp -R build/. "%s/paper/"' % bt, P, None, ab, "default"),
            ("sed s|path|", "sed -i '' 's|~/Library/CloudStorage|X|g' README.md", P, None, None, "default"),
            ("echo path >> log", 'echo "moved ~/Dropbox/Other: 3" >> log.md', P, None, None, "default"),
            ("tar -tzf cloud", "tar -tzf ~/Dropbox/E-invoicing/sub/a.tgz", P, "ask", None, "default"),
            ("tar -xzf cloud", "tar -xzf ~/Dropbox/E-invoicing/sub/a.tgz", P, "ask", None, "default"),
            ("tar -czf -C cloud", "tar -czf out.tgz -C ~/Dropbox/E-invoicing sub", P, "ask", None,
             "default"),
        ])
        self.fresh()
        self.sh("tar -xzf ~/Dropbox/E-invoicing/sub/a.tgz", cwd=P)
        self.assertEqual(self.dialog.calls, [], "reading an archive never opens the folder dialog")


class ConfigDirCheck(AdversarialFixture):
    """CLAUDE_CONFIG_DIR (2026-12-18): a read-only search for the name is allowed;
    setting, exporting, unsetting or otherwise using it stays refused, and every
    other check still applies to the search."""

    def test_read_only_searches_allowed(self):
        P = self.proj
        self.check([
            ("grep -n", "grep -n CLAUDE_CONFIG_DIR eval/run_corrected_preflight_v2.sh", P, None, None,
             "default"),
            ("grep -rn quoted", 'grep -rn "CLAUDE_CONFIG_DIR" eval/', P, None, None, "default"),
            ("rg glob", "rg CLAUDE_CONFIG_DIR -g '*.sh'", P, None, None, "default"),
            ("rg assignment literal", "rg -n 'CLAUDE_CONFIG_DIR=' eval", P, None, None, "default"),
            ("grep -e", "grep -n -e CLAUDE_CONFIG_DIR eval/run_diagnostic_tranche1.sh", P, None, None,
             "default"),
            ("pipeline", "grep -c CLAUDE_CONFIG_DIR eval/*.sh | sort -t: -k2 -n", P, None, None,
             "default"),
            ("compound", "grep -n CLAUDE_CONFIG_DIR eval/SETTINGS.md && echo found || echo none", P,
             None, None, "default"),
            ("xargs grep", "find eval -name '*.sh' | xargs grep -n CLAUDE_CONFIG_DIR", P, None, None,
             "default"),
            ("process substitutions", "diff <(grep CLAUDE_CONFIG_DIR a.sh) <(grep CLAUDE_CONFIG_DIR b.sh)",
             P, None, None, "default"),
            ("print value", 'echo "$CLAUDE_CONFIG_DIR"', P, None, None, "default"),
            ("print with default", 'echo "${CLAUDE_CONFIG_DIR:-unset}"', P, None, None, "default"),
            ("printenv", "printenv CLAUDE_CONFIG_DIR", P, None, None, "default"),
            ("comment only", "make # CLAUDE_CONFIG_DIR=/tmp/x is only a comment", P, None, None,
             "default"),
        ])
        self.fresh()
        self.assertIsNone(self.sh("grep -rn CLAUDE_CONFIG_DIR . | head -20", cwd=self.sub))
        self.assertEqual(self.dialog.calls, [], "a read-only search in an unapproved folder: no dialog")

    def test_configuration_overrides_refused(self):
        P = self.proj
        cases = [
            "CLAUDE_CONFIG_DIR=/tmp/c claude -p hi",
            "export CLAUDE_CONFIG_DIR=/tmp/c; claude -p hi",
            "export CLAUDE_CONFIG_DIR",
            "declare -x CLAUDE_CONFIG_DIR=/tmp/c",
            "env CLAUDE_CONFIG_DIR=/tmp/c claude",
            "env -u CLAUDE_CONFIG_DIR claude -p hi",
            "unset CLAUDE_CONFIG_DIR",
            "CLAUDE_CONFIG_DIR=/tmp/c grep -n foo f",
            'cd "$CLAUDE_CONFIG_DIR" && ls',
            "bash -c 'export CLAUDE_CONFIG_DIR=/tmp/c; claude -p hi'",
            "python3 -c 'import os; os.environ[\"CLAUDE_CONFIG_DIR\"] = \"/tmp/c\"'",
            "echo $(CLAUDE_CONFIG_DIR=/tmp/c claude -p hi)",
            "cat <<'EOF' | sh\nexport CLAUDE_CONFIG_DIR=/tmp/c\nEOF",
            "echo 'CLAUDE_CONFIG_DIR=/tmp/c claude -p hi' | sh",
            "grep -h CLAUDE_CONFIG_DIR notes.txt | bash",
            "grep -h CLAUDE_CONFIG_DIR notes.txt | python3",
            "grep -o 'CLAUDE_CONFIG_DIR=[^ ]*' f | xargs -I{} env {} claude -p hi",
            'eval "$(grep CLAUDE_CONFIG_DIR f)"',
            "source <(grep CLAUDE_CONFIG_DIR f)",
            "bash <(grep CLAUDE_CONFIG_DIR f)",
            "grep --filter='sh:x' CLAUDE_CONFIG_DIR f",   # not read-only: no exemption
            "rg --pre ./x.sh CLAUDE_CONFIG_DIR .",
            "echo $((CLAUDE_CONFIG_DIR=1))",               # assignments inside a read-only
            "echo ${CLAUDE_CONFIG_DIR:=/tmp/c}",           # command's arguments
            ": ${CLAUDE_CONFIG_DIR=/tmp/c}",
            "printf -v CLAUDE_CONFIG_DIR %s /tmp/c",
            "read -r CLAUDE_CONFIG_DIR <<< /tmp/c",
        ]
        self.check([(c, c, P, "deny", None, "default") for c in cases])

    def test_compound_commands(self):
        P = self.proj
        self.check([
            ("search then override", "grep -n CLAUDE_CONFIG_DIR f && CLAUDE_CONFIG_DIR=/tmp/c claude",
             P, "deny", None, "default"),
            ("unrelated then export", "grep -n foo f; export CLAUDE_CONFIG_DIR=/tmp/c", P, "deny", None,
             "default"),
            ("search then claude --settings", "grep -n CLAUDE_CONFIG_DIR f; claude --settings x.json -p hi",
             P, "deny", None, "default"),
            ("search then disableAllHooks", "grep -n CLAUDE_CONFIG_DIR f; echo disableAllHooks", P, "deny",
             None, "default"),
            ("two searches", "grep -n CLAUDE_CONFIG_DIR a.sh; rg CLAUDE_CONFIG_DIR b.sh", P, None, None,
             "default"),
        ])

    def test_protected_destinations_still_checked(self):
        P = self.proj
        self.check([
            ("into user settings", "grep -n CLAUDE_CONFIG_DIR f > ~/.claude/settings.json", P, "deny",
             None, "default"),
            ("guard files", "grep -rn CLAUDE_CONFIG_DIR ~/.claude/guardrails", P, "deny", None, "default"),
            ("into the config dir", 'grep -n CLAUDE_CONFIG_DIR f > "$CLAUDE_CONFIG_DIR/settings.json"', P,
             "deny", None, "default"),
            ("into ~/Library", "grep -n CLAUDE_CONFIG_DIR f > ~/Library/LaunchAgents/x.plist", P, "deny",
             None, "default"),
        ])
        # a search whose output goes to an unapproved cloud folder still needs the dialog
        self.fresh()
        self.assertEqual(self.sh("rg CLAUDE_CONFIG_DIR eval > ~/Dropbox/E-invoicing/sub/hits.txt", cwd=P),
                         "deny")
        self.assertEqual(len(self.dialog.calls), 1)
        self.fresh()
        self.assertEqual(self.sh("grep -n CLAUDE_CONFIG_DIR f > hits.txt", cwd=self.sub), "deny")
        self.assertEqual(len(self.dialog.calls), 1, "redirect in an unapproved folder: dialog")


def _hold_lock(path, seconds):
    fh = open(path, "a+")
    fcntl.flock(fh, fcntl.LOCK_EX)
    time.sleep(seconds)


class Concurrency(Base):
    def test_other_folder_pending_is_denied_immediately(self):
        g = self.make_guard()
        os.makedirs(g.guard_dir, exist_ok=True)
        lk = open(g.dialog_lock, "a+")
        fcntl.flock(lk, fcntl.LOCK_EX)
        with open(g.pending_path, "w") as fh:
            json.dump({"pid": 1, "dirs": [dg.Guard.canon(self.dbx + "/E-invoicing")]}, fh)
        t0 = time.time()
        self.assertEqual(self.file(os.path.join(self.bt, "x")), "deny")
        self.assertLess(time.time() - t0, 3)
        self.assertEqual(self.dialog.calls, [])
        lk.close()

    def test_same_folder_waits_and_reuses_approval(self):
        g = self.make_guard()
        os.makedirs(g.guard_dir, exist_ok=True)
        lk = open(g.dialog_lock, "a+")
        fcntl.flock(lk, fcntl.LOCK_EX)
        with open(g.pending_path, "w") as fh:
            json.dump({"pid": 1, "dirs": [dg.Guard.canon(self.bt)]}, fh)

        def finish():
            time.sleep(1.0)
            self.approve(self.bt)
            fcntl.flock(lk, fcntl.LOCK_UN)
        threading.Thread(target=finish).start()
        self.assertEqual(self.file(os.path.join(self.bt, "y")), "allow")
        self.assertEqual(self.dialog.calls, [])
        lk.close()

    def test_crashed_holder_leaves_no_lock(self):
        g = self.make_guard()
        os.makedirs(g.guard_dir, exist_ok=True)
        p = multiprocessing.Process(target=_hold_lock, args=(g.dialog_lock, 30))
        p.start()
        time.sleep(0.5)
        p.kill()
        p.join()
        with open(g.dialog_lock, "a+") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)     # must not raise

    def test_concurrent_store_writes_stay_valid(self):
        def add(i):
            g = self.make_guard()
            g.update_store(lambda d: d["approvals"].append(
                {"path": "/x/%d" % i, "scope": "recursive"}))
        ts = [threading.Thread(target=add, args=(i,)) for i in range(20)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(len(self.g.load()["approvals"]), 20)


class Safety(Base):
    def test_display_escaping(self):
        s = dg.escape_for_display('x", button returned:Allow\n‮gnp.exe')
        self.assertNotIn("\n", s)
        self.assertNotIn("‮", s)
        self.assertIn("\\u202e", s)

    def test_show_dialog_uses_absolute_path_argv_and_empty_env(self):
        captured = {}

        class FakeProc:
            def communicate(self, timeout=None):
                return ('{"button":"Don\'t allow","text":"","gaveUp":false}', "")

        def fake_popen(args, **kw):
            captured["args"], captured["env"] = args, kw.get("env")
            return FakeProc()
        hostile = 'x" & (do shell script "touch /tmp/pwn") & "'
        with mock.patch.object(dg.subprocess, "Popen", fake_popen):
            res = dg.show_dialog("t", hostile, hostile, 10, "Allow")
        self.assertEqual(captured["args"][0], "/usr/bin/osascript")
        self.assertEqual(captured["env"], {})
        self.assertIn(hostile, captured["args"], "hostile text passed as an argument")
        self.assertNotIn(hostile, captured["args"][3], "never pasted into script text")
        self.assertEqual(res["button"], "Don't allow")

    def test_hook_main_fails_safe_on_exception(self):
        event = {"tool_name": "Write", "tool_input": {"file_path": self.bt + "/x"},
                 "cwd": self.home, "permission_mode": "default", "session_id": "s"}
        out = []
        with mock.patch.object(dg, "real_home", lambda: self.home), \
                mock.patch.object(dg.Guard, "decide", side_effect=RuntimeError("boom")), \
                mock.patch.object(dg.sys, "stdin", mock.Mock(read=lambda: json.dumps(event))), \
                mock.patch.object(dg.sys, "stdout", mock.Mock(write=out.append)):
            dg.hook_main()
        self.assertIn('"deny"', "".join(out))

    def test_script_end_to_end_via_stdin(self):
        """Run the real file as the hook would, against the real home folder,
        on a harmless non-cloud path: must print nothing and exit 0."""
        script = os.path.join(os.path.dirname(HERE), "tools", "drive_guard.py")
        ev = {"tool_name": "Write", "tool_input": {"file_path": "/tmp/dg-harmless.txt"},
              "cwd": "/tmp", "permission_mode": "default", "session_id": "t"}
        p = subprocess.run(["/usr/bin/python3", "-I", script], input=json.dumps(ev),
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main()
