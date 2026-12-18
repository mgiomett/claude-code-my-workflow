#!/usr/bin/env python3
"""
apply_drive_settings: install the cloud-folder guard and its settings.

    /usr/bin/python3 apply_drive_settings.py            # dry run: shows the full diff
    /usr/bin/python3 apply_drive_settings.py --apply    # installs (see below)
    /usr/bin/python3 apply_drive_settings.py --check    # health check, changes nothing

Run it yourself in Terminal. Claude cannot (and should not) edit its own
permission settings.

What --apply does, in order:
  1. Refuses while any running Claude Code session is older than MIN_VERSION, or
     while the `claude` on PATH is older than that.
  2. Writes a timestamped backup of ~/.claude/settings.json, never overwriting an
     existing one, and records the restore command in ~/claude-settings-restore.txt.
  3. Copies drive_guard.py to ~/.claude/guardrails/bin/.
  4. Builds the new settings, changing only the keys this script owns:
       - permissions.defaultMode = "default"
       - removes Edit(~/Library/**); adds one deny per ~/Library child except
         CloudStorage (bare name and /**), plus a fixed list of auto-run folders
       - denies Read/Edit on ~/.claude/guardrails/**
       - ask rules on Google Drive connector writes and on Edit(~/.claude/settings.json)
       - the PreToolUse hook entry for drive_guard.py (exec form, fail-closed)
     Rules it added earlier are tracked in ~/.claude/guardrails/owned.json, so a
     re-run replaces them instead of piling up.
  5. Validates the candidate (structure, then a headless `claude -p --settings`
     smoke run that must not report settings that "did not load").
  6. Re-checks that the live file didn't change meanwhile, then replaces it
     atomically. Settings reload live in open sessions.
  7. Runs the smoke test again on the live file and `claude doctor`; on any
     failure it restores the backup automatically.
  8. Runs --check.

Recovery without Claude: the restore command printed at the end (also saved in
~/claude-settings-restore.txt), or start one session with
    claude --settings '{"disableAllHooks": true}'

Written for the macOS system Python (3.9).
"""

from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import time

MIN_VERSION = (2, 1, 314)
OLD_LIBRARY_RULE = "Edit(~/Library/**)"
FIXED_LIBRARY = [
    "LaunchAgents", "Scripts", "Workflows", "StartupItems", "Services", "Input Methods",
    "PreferencePanes", "QuickLook", "Spotlight", "Internet Plug-Ins", "Application Scripts",
    "KeyBindings", "Python", "R", "Jupyter", "Java", "texlive", "texmf", "Developer",
    "Frameworks", "Automator", "Contextual Menu Items", "Components", "Widgets",
    "Address Book Plug-Ins",
]
CONNECTOR_ASK = ["mcp__*__create_file", "mcp__*__update_file", "mcp__*__copy_file",
                 "mcp__*__trash_file", "mcp__*__share_file"]
HOOK_MATCHER = "Bash|Write|Edit|MultiEdit|NotebookEdit|mcp__terminal__run_in_terminal"
SMOKE_PROMPT = "Reply with the single word OK."


# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #

def home() -> str:
    return pwd.getpwuid(os.getuid()).pw_dir


class Paths:
    def __init__(self, h: str):
        self.home = h
        self.claude = os.path.join(h, ".claude")
        self.settings = os.path.join(self.claude, "settings.json")
        self.guard_dir = os.path.join(self.claude, "guardrails")
        self.bin = os.path.join(self.guard_dir, "bin")
        self.installed_guard = os.path.join(self.bin, "drive_guard.py")
        self.owned = os.path.join(self.guard_dir, "owned.json")
        self.backups = os.path.join(self.claude, "backups")
        self.restore_note = os.path.join(h, "claude-settings-restore.txt")
        self.library = os.path.join(h, "Library")
        self.sessions = os.path.join(self.claude, "sessions")
        self.claude_json = os.path.join(h, ".claude.json")
        self.repo_guard = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                       "drive_guard.py")


# --------------------------------------------------------------------------- #
# Rule generation (pure functions, unit-tested)
# --------------------------------------------------------------------------- #

def gitignore_escape(name: str) -> str:
    """Escape a single path component for a gitignore-style permission rule."""
    out = re.sub(r"([\[\]*?\\])", r"\\\1", name)
    if out.startswith("!") or out.startswith("#"):
        out = "\\" + out
    m = re.search(r" +$", out)
    if m:
        out = out[:m.start()] + "\\ " * len(m.group(0))
    return out


def library_rules(children, fixed=FIXED_LIBRARY):
    names = sorted(set(c for c in children if c != "CloudStorage") | set(fixed),
                   key=str.casefold)
    rules = []
    for n in names:
        e = gitignore_escape(n)
        rules.append("Edit(~/Library/%s)" % e)
        rules.append("Edit(~/Library/%s/**)" % e)
    return rules


def hook_entry(h: str) -> dict:
    return {
        "matcher": HOOK_MATCHER,
        "hooks": [{
            "type": "command",
            "command": "/usr/bin/python3",
            "args": ["-I", os.path.join(h, ".claude", "guardrails", "bin", "drive_guard.py")],
            "timeout": 150,
            "onFailure": "block",
        }],
    }


def is_our_hook(entry) -> bool:
    try:
        return any("drive_guard.py" in " ".join(hk.get("args", []) + [hk.get("command", "")])
                   for hk in entry.get("hooks", []))
    except Exception:
        return False


def build_settings(old: dict, children, h: str, previously_owned: dict):
    """Return (new_settings, owned) without touching disk."""
    new = json.loads(json.dumps(old))            # deep copy
    perms = new.setdefault("permissions", {})
    deny = list(perms.get("deny", []))
    ask = list(perms.get("ask", []))

    prev_deny = set(previously_owned.get("deny", []))
    prev_ask = set(previously_owned.get("ask", []))
    deny = [r for r in deny if r not in prev_deny and r != OLD_LIBRARY_RULE]
    ask = [r for r in ask if r not in prev_ask]

    add_deny = library_rules(children) + ["Read(~/.claude/guardrails/**)",
                                          "Edit(~/.claude/guardrails/**)"]
    add_ask = CONNECTOR_ASK + ["Edit(~/.claude/settings.json)"]
    owned_deny = [r for r in add_deny if r not in deny]
    owned_ask = [r for r in add_ask if r not in ask]
    perms["deny"] = deny + owned_deny
    perms["ask"] = ask + owned_ask
    perms["defaultMode"] = "default"

    hooks = new.setdefault("hooks", {})
    pre = [e for e in hooks.get("PreToolUse", []) if not is_our_hook(e)]
    pre.append(hook_entry(h))
    hooks["PreToolUse"] = pre

    owned = {"deny": owned_deny, "ask": owned_ask,
             "removed": [OLD_LIBRARY_RULE] if OLD_LIBRARY_RULE in old.get(
                 "permissions", {}).get("deny", []) else previously_owned.get("removed", []),
             "defaultMode_before": old.get("permissions", {}).get("defaultMode",
                                                                   previously_owned.get(
                                                                       "defaultMode_before"))}
    return new, owned


def validate_structure(s: dict):
    """Cheap local checks; returns a list of problems."""
    problems = []
    if not isinstance(s, dict):
        return ["settings is not an object"]
    p = s.get("permissions", {})
    for key in ("allow", "deny", "ask"):
        v = p.get(key, [])
        if not isinstance(v, list) or not all(isinstance(r, str) and r for r in v):
            problems.append("permissions.%s must be a list of non-empty strings" % key)
        for r in v if isinstance(v, list) else []:
            if isinstance(r, str) and not re.fullmatch(r"[A-Za-z_][\w*-]*(\(.+\))?", r, re.S):
                problems.append("suspicious rule: %r" % r)
    if p.get("defaultMode") not in (None, "default", "acceptEdits", "plan", "auto",
                                    "dontAsk", "bypassPermissions", "manual"):
        problems.append("bad defaultMode")
    hooks = s.get("hooks", {})
    if not isinstance(hooks, dict):
        problems.append("hooks must be an object")
    else:
        for ev, entries in hooks.items():
            if not isinstance(entries, list):
                problems.append("hooks.%s must be a list" % ev)
                continue
            for e in entries:
                if not isinstance(e, dict) or not isinstance(e.get("hooks"), list):
                    problems.append("hooks.%s entry malformed" % ev)
                    continue
                for hk in e["hooks"]:
                    if hk.get("type") == "command" and not isinstance(hk.get("command"), str):
                        problems.append("hooks.%s command missing" % ev)
                    if "args" in hk and not (isinstance(hk["args"], list)
                                             and all(isinstance(a, str) for a in hk["args"])):
                        problems.append("hooks.%s args must be strings" % ev)
                    if "onFailure" in hk and hk["onFailure"] not in ("continue", "block"):
                        problems.append("hooks.%s bad onFailure" % ev)
    try:
        json.loads(json.dumps(s))
    except Exception as e:
        problems.append("not serialisable: %s" % e)
    return problems


def parse_version(s: str):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", s or "")
    return tuple(int(x) for x in m.groups()) if m else None


def settings_load_problems(stderr: str):
    """Lines from a `claude -p` run saying settings did not load or were skipped."""
    bad = []
    low = stderr.casefold()
    if "did not load" in low or "were skipped" in low or "settings error" in low:
        bad.append(stderr.strip()[-2000:])
    return bad


# --------------------------------------------------------------------------- #
# Environment probes
# --------------------------------------------------------------------------- #

def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def running_sessions(P: Paths):
    """[(pid, version_tuple_or_None, source)] for live Claude Code processes."""
    found = {}
    try:
        for fn in os.listdir(P.sessions):
            if not fn.endswith(".json"):
                continue
            try:
                with open(os.path.join(P.sessions, fn)) as fh:
                    d = json.load(fh)
                pid = int(d.get("pid") or fn[:-5])
            except Exception:
                continue
            if pid_alive(pid):
                found[pid] = (parse_version(str(d.get("version", ""))), "session file")
    except FileNotFoundError:
        pass
    try:
        out = subprocess.run(["/bin/ps", "-axo", "pid=,args="], capture_output=True,
                             text=True, timeout=10).stdout
        for line in out.splitlines():
            line = line.strip()
            m = re.match(r"(\d+)\s+(\S+)", line)
            if not m:
                continue
            pid, exe = int(m.group(1)), m.group(2)
            base = os.path.basename(exe)
            if base != "claude":
                continue
            v = None
            mv = re.search(r"/(?:versions|claude-code)/(\d+\.\d+\.\d+)", exe)
            if mv:
                v = parse_version(mv.group(1))
            if pid not in found or (found[pid][0] is None and v):
                found[pid] = (v or (found.get(pid, (None,))[0]), "process")
    except Exception:
        pass
    return [(pid, v, src) for pid, (v, src) in sorted(found.items())]


def cli_version():
    try:
        out = subprocess.run(["claude", "--version"], capture_output=True, text=True,
                             timeout=30).stdout
        return parse_version(out)
    except Exception:
        return None


def smoke(settings_file=None, timeout=180):
    """Headless run; returns (ok, details)."""
    cmd = ["claude", "-p", SMOKE_PROMPT, "--output-format", "text"]
    if settings_file:
        cmd += ["--settings", settings_file]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        return False, "could not run claude -p: %s" % e
    probs = settings_load_problems(p.stderr)
    if probs:
        return False, "settings did not load cleanly:\n" + "\n".join(probs)
    if p.returncode != 0:
        return False, "claude -p exited %d: %s" % (p.returncode, (p.stderr or p.stdout)[-800:])
    return True, p.stdout.strip()[:200]


def doctor(timeout=120):
    try:
        p = subprocess.run(["claude", "doctor"], capture_output=True, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL)
    except Exception as e:
        return None, "could not run claude doctor: %s" % e
    text = (p.stdout + p.stderr)
    bad = re.search(r"(rejected|invalid setting|did not load|settings error)", text, re.I)
    return (not bad), text[-3000:]


def sha(path):
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except FileNotFoundError:
        return None


def load_json(path, default):
    try:
        with open(path) as fh:
            return json.load(fh)
    except FileNotFoundError:
        return default


def atomic_write_json(path, data):
    d = os.path.dirname(path)
    tmp = os.path.join(d, ".%s.tmp.%d" % (os.path.basename(path), os.getpid()))
    with open(tmp, "w") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def library_children(P: Paths):
    try:
        return sorted(os.listdir(P.library))
    except FileNotFoundError:
        return []


def diff_text(a: dict, b: dict) -> str:
    import difflib
    sa = json.dumps(a, indent=2, ensure_ascii=False).splitlines()
    sb = json.dumps(b, indent=2, ensure_ascii=False).splitlines()
    return "\n".join(difflib.unified_diff(sa, sb, "settings.json (live)",
                                          "settings.json (new)", lineterm=""))


# --------------------------------------------------------------------------- #
# Check
# --------------------------------------------------------------------------- #

def project_dirs(P: Paths):
    dirs = set()
    d = load_json(P.claude_json, {})
    if isinstance(d, dict) and isinstance(d.get("projects"), dict):
        dirs.update(d["projects"].keys())
    try:
        for fn in os.listdir(P.sessions):
            s = load_json(os.path.join(P.sessions, fn), {})
            if isinstance(s, dict) and isinstance(s.get("cwd"), str):
                dirs.add(s["cwd"])
    except FileNotFoundError:
        pass
    return sorted(dirs)


def check(P: Paths) -> int:
    issues, notes = [], []
    if not os.path.exists(P.installed_guard):
        print("check: the drive guard is not installed. OK.")
        return 0
    if sha(P.repo_guard) and sha(P.repo_guard) != sha(P.installed_guard):
        issues.append("installed drive_guard.py differs from the repo copy "
                      "(re-run --apply to update it)")
    try:
        r = subprocess.run(["/usr/bin/python3", "-I", "-c", "print(1)"], capture_output=True,
                           text=True, timeout=30)
        if r.returncode != 0 or r.stdout.strip() != "1":
            issues.append("/usr/bin/python3 does not start: the guard would block all work. "
                          "Reinstall Command Line Tools (xcode-select --install) or restore "
                          "the settings backup.")
    except Exception as e:
        issues.append("/usr/bin/python3 check failed: %s" % e)
    live = load_json(P.settings, {})
    deny = set(live.get("permissions", {}).get("deny", []))
    missing = [c for c in library_children(P) if c != "CloudStorage"
               and "Edit(~/Library/%s/**)" % gitignore_escape(c) not in deny]
    if missing:
        issues.append("new ~/Library folders without a deny rule (re-run --apply): "
                      + ", ".join(missing))
    for d in project_dirs(P):
        for fn in ("settings.json", "settings.local.json"):
            p = os.path.join(d, ".claude", fn)
            try:
                with open(p) as fh:
                    if "disableallhooks" in fh.read().casefold():
                        issues.append("%s mentions disableAllHooks: hooks may be off there" % p)
            except (FileNotFoundError, PermissionError, IsADirectoryError, OSError):
                continue
    if not any(is_our_hook(e) for e in live.get("hooks", {}).get("PreToolUse", [])):
        issues.append("the guard is installed but not wired in settings.json")
    for i in issues:
        print("check: PROBLEM: " + i)
    for n in notes:
        print("check: note: " + n)
    if not issues:
        print("check: OK")
    return 1 if issues else 0


# --------------------------------------------------------------------------- #
# Apply
# --------------------------------------------------------------------------- #

def restore_command(backup: str, P: Paths) -> str:
    return "cp %s %s" % (shlex_quote(backup), shlex_quote(P.settings))


def shlex_quote(s: str) -> str:
    import shlex
    return shlex.quote(s)


def apply(P: Paths, args) -> int:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("Run --apply yourself in an interactive Terminal.", file=sys.stderr)
        return 2
    if not os.path.exists(P.repo_guard):
        print("drive_guard.py not found next to this script.", file=sys.stderr)
        return 2

    # 1. versions
    v = cli_version()
    if v is None or v < MIN_VERSION:
        print("The `claude` on your PATH is %s; %s or later is required. Run `claude update` "
              "first." % ("unknown" if v is None else ".".join(map(str, v)),
                          ".".join(map(str, MIN_VERSION))), file=sys.stderr)
        return 2
    old_sessions = [(pid, ver) for pid, ver, _ in running_sessions(P)
                    if ver is not None and ver < MIN_VERSION]
    unknown = [pid for pid, ver, _ in running_sessions(P) if ver is None]
    if old_sessions:
        print("Quit these older Claude Code sessions first:", file=sys.stderr)
        for pid, ver in old_sessions:
            print("  pid %d  version %s" % (pid, ".".join(map(str, ver))), file=sys.stderr)
        return 2
    if unknown and "--accept-unknown-sessions" not in args:
        print("Running Claude processes with an unknown version: %s\n"
              "Quit them, or re-run with --accept-unknown-sessions if you are sure they are "
              "current." % ", ".join(map(str, unknown)), file=sys.stderr)
        return 2

    # 2. read live + backup
    before_hash = sha(P.settings)
    live = load_json(P.settings, {})
    os.makedirs(P.backups, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = os.path.join(P.backups, "settings.json.pre-drive-guard.%s" % stamp)
    n = 1
    while os.path.exists(backup):
        backup = os.path.join(P.backups, "settings.json.pre-drive-guard.%s.%d" % (stamp, n))
        n += 1
    if os.path.exists(P.settings):
        shutil.copy2(P.settings, backup)
    with open(P.restore_note, "a") as fh:
        fh.write("%s  restore Claude Code settings from before the drive guard:\n  %s\n"
                 % (stamp, restore_command(backup, P)))

    # 3. build candidate
    prev = load_json(P.owned, {})
    new, owned = build_settings(live, library_children(P), P.home, prev)
    probs = validate_structure(new)
    if probs:
        print("Refusing: the generated settings failed local checks:\n  "
              + "\n  ".join(probs), file=sys.stderr)
        return 1

    # 4. install the guard (needed before the smoke run, since the candidate wires it)
    os.makedirs(P.bin, mode=0o700, exist_ok=True)
    os.chmod(P.guard_dir, 0o700)
    tmpg = P.installed_guard + ".tmp"
    shutil.copy2(P.repo_guard, tmpg)
    os.chmod(tmpg, 0o755)
    os.replace(tmpg, P.installed_guard)
    r = subprocess.run(["/usr/bin/python3", "-I", P.installed_guard],
                       input='{"tool_name":"Read","tool_input":{}}', capture_output=True,
                       text=True, timeout=60)
    if r.returncode != 0:
        print("Refusing: the installed guard does not run: %s" % r.stderr[-800:],
              file=sys.stderr)
        return 1

    # 5. smoke run with the candidate layered on top
    cand = os.path.join(P.guard_dir, "candidate-settings.json")
    atomic_write_json(cand, new)
    ok, det = smoke(cand)
    if not ok:
        print("Refusing: the candidate settings failed the smoke test.\n" + det, file=sys.stderr)
        return 1

    # 6. swap, if the live file did not change meanwhile
    if sha(P.settings) != before_hash:
        print("Refusing: ~/.claude/settings.json changed while preparing. Re-run.",
              file=sys.stderr)
        return 1
    atomic_write_json(P.settings, new)
    atomic_write_json(P.owned, owned)

    # 7. verify on the live file; restore on failure
    ok1, det1 = smoke(None)
    ok2, det2 = doctor()
    if not ok1 or ok2 is False:
        shutil.copy2(backup, P.settings)
        print("Verification FAILED after the swap; the backup was restored.\n"
              "smoke: %s\ndoctor: %s" % (det1, det2), file=sys.stderr)
        return 1
    try:
        os.unlink(cand)
    except OSError:
        pass

    print("Installed. The guard is active in every session (settings reload live).")
    print("Backup: %s" % backup)
    print("Restore (no Claude needed):  %s" % restore_command(backup, P))
    print("(also saved in %s)" % P.restore_note)
    if ok2 is None:
        print("note: claude doctor could not be run: %s" % det2)
    return check(P)


def dry_run(P: Paths) -> int:
    live = load_json(P.settings, {})
    prev = load_json(P.owned, {})
    new, owned = build_settings(live, library_children(P), P.home, prev)
    print(diff_text(live, new) or "(no settings changes)")
    probs = validate_structure(new)
    if probs:
        print("\nLocal checks FAILED:\n  " + "\n  ".join(probs))
    print("\nGuard: %s -> %s (%s)" % (
        P.repo_guard, P.installed_guard,
        "new install" if not os.path.exists(P.installed_guard) else
        ("unchanged" if sha(P.repo_guard) == sha(P.installed_guard) else "will be updated")))
    print("Library deny rules: %d (from %d folders + fixed list); owned ask rules: %d"
          % (len([r for r in owned["deny"] if r.startswith("Edit(~/Library/")]),
             len([c for c in library_children(P) if c != "CloudStorage"]), len(owned["ask"])))
    sessions = running_sessions(P)
    old = [s for s in sessions if s[1] is not None and s[1] < MIN_VERSION]
    print("Running Claude sessions: %d (%d older than %s, %d unknown)"
          % (len(sessions), len(old), ".".join(map(str, MIN_VERSION)),
             len([s for s in sessions if s[1] is None])))
    v = cli_version()
    print("claude on PATH: %s (need %s)" % ("unknown" if v is None else ".".join(map(str, v)),
                                            ".".join(map(str, MIN_VERSION))))
    print("\nNothing was changed. Run with --apply to install.")
    return 0


def main(argv) -> int:
    P = Paths(home())
    if "--check" in argv:
        return check(P)
    if "--apply" in argv:
        return apply(P, argv)
    return dry_run(P)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
