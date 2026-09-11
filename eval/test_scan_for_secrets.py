#!/usr/bin/env python3
"""
test_scan_for_secrets.py — regression suite for the secret boundary.

    python3 eval/test_scan_for_secrets.py

The scanner's result can halt archival, so it is itself a load-bearing
component and must be tested like one. Every synthetic credential below is a
FAKE built from a literal prefix and filler; no real token appears in this file,
and no test prints a matched value.

The ten cases are the ones the cross-audit required after the previous
generation reported "clean" three different ways it had not earned:
an unreadable file skipped silently, a compressed bundle read as text, and a
tip-only scan presented as history coverage.
"""
from __future__ import annotations

import importlib.util
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import contextlib

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("sfs", HERE / "scan_for_secrets.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)

PASS = FAIL = 0
FAILED: list[str] = []


def case(name: str, fn) -> None:
    global PASS, FAIL
    try:
        ok = fn()
    except Exception as e:                                   # noqa: BLE001
        ok = False
        name = f"{name}  [raised {type(e).__name__}: {e}]"
    if ok:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        FAILED.append(name)
        print(f"  FAIL  {name}")


# Synthetic, obviously fake credentials. Prefix + filler, never a real value.
FAKE_ANT = "sk-ant-" + "A" * 30 + "b7Q2"
FAKE_LONG = "Zq7" + "".join("abcdefghijkmnopqrstuvwxyz0123456789"[i % 35] for i in range(70))


def run_cli(*args: str) -> tuple[int, str]:
    r = subprocess.run([sys.executable, str(HERE / "scan_for_secrets.py"), *args],
                       capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def git(cwd, *a):
    return subprocess.run(["git", "-C", str(cwd), *a], capture_output=True, text=True)


def make_repo(d: pathlib.Path) -> pathlib.Path:
    r = d / "repo"
    r.mkdir()
    git(r, "init", "-q")
    git(r, "config", "user.name", "t")
    git(r, "config", "user.email", "t@t")
    return r


def commit(r: pathlib.Path, msg: str):
    git(r, "add", "-A")
    git(r, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", msg)


# --------------------------------------------------------------------------
# 1. Unreadable input fails closed and is not counted as scanned
# --------------------------------------------------------------------------
def t_unreadable():
    with tempfile.TemporaryDirectory() as d:
        p = pathlib.Path(d) / "locked.txt"
        p.write_text("harmless")
        os.chmod(p, 0o000)
        try:
            rep = S.Report()
            S.scan_files([p], rep)
            return (rep.read_failed and rep.read_ok == 0
                    and rep.discovered == 1 and rep.failed)
        finally:
            os.chmod(p, 0o644)


case("1  unreadable input fails closed and is NOT counted as scanned", t_unreadable)


# --------------------------------------------------------------------------
# 2. A raw bundle is refused / directed to git-history mode
# --------------------------------------------------------------------------
def t_bundle_refused():
    with tempfile.TemporaryDirectory() as d:
        r = make_repo(pathlib.Path(d))
        (r / "a.txt").write_text("x")
        commit(r, "c1")
        b = pathlib.Path(d) / "x.bundle"
        git(r, "bundle", "create", str(b), "HEAD")
        if not b.is_file():
            return False
        rep = S.Report()
        S.scan_files([b], rep)
        return (rep.failed and rep.read_ok == 0
                and any("git bundle" in why for _, why in rep.read_failed))


case("2  a raw .bundle is refused and directed to git-history mode", t_bundle_refused)


# --------------------------------------------------------------------------
# 3. A secret in an earlier commit, deleted at the tip, still HALTs
# --------------------------------------------------------------------------
def t_history_secret():
    with tempfile.TemporaryDirectory() as d:
        r = make_repo(pathlib.Path(d))
        (r / "conf.txt").write_text(f"api_key = {FAKE_ANT}\n")
        commit(r, "add secret")
        (r / "conf.txt").unlink()
        commit(r, "delete it")
        # tip tree is clean
        tip = S.Report()
        S.scan_files([r / "conf.txt"], tip)          # file is gone -> coverage failure
        hist = S.Report()
        S.scan_git(str(r), ["HEAD"], hist)
        return bool(hist.halting) and any(
            "sk-ant" in v for v in hist.halting.values())


case("3  a secret in an earlier commit, deleted at the tip, still HALTs", t_history_secret)


# --------------------------------------------------------------------------
# 4. Duplicate blobs scanned once, path retained
# --------------------------------------------------------------------------
def t_dedup():
    with tempfile.TemporaryDirectory() as d:
        r = make_repo(pathlib.Path(d))
        (r / "one.txt").write_text("identical content\n")
        (r / "two.txt").write_text("identical content\n")
        commit(r, "two identical files")
        blobs = S.git_blobs(str(r), ["HEAD"])
        oids = [o for o, _ in blobs]
        paths = [p for _, p in blobs]
        # one blob object, one entry, and a path is retained for it
        return (len(oids) == len(set(oids))
                and sum(1 for p in paths if p in ("one.txt", "two.txt")) == 1)


case("4  duplicate blobs are scanned once, with a path retained", t_dedup)


# --------------------------------------------------------------------------
# 5. Generated/minified HTML with harmless opaque assets does NOT halt
# --------------------------------------------------------------------------
def t_generated_html_ok():
    body = "<html><body><script>var d=\"" + FAKE_LONG + "\";</script>" + "x" * 2000 + "</body></html>"
    halting, info, _, gen = S.analyze("guide/workflow-guide.html", body.encode())
    return not halting and info >= 1 and gen is True


case("5  generated HTML with harmless opaque assets does NOT halt (informational)",
     t_generated_html_ok)


# --------------------------------------------------------------------------
# 6. A known token signature in that same HTML DOES halt
# --------------------------------------------------------------------------
def t_generated_html_token():
    body = ("<html><body><script>var d=\"" + FAKE_LONG + "\";</script>"
            + "x" * 2000 + "<!-- " + FAKE_ANT + " --></body></html>")
    halting, _, _, _ = S.analyze("guide/workflow-guide.html", body.encode())
    return "sk-ant" in halting


case("6  a known token signature in the same HTML DOES halt", t_generated_html_token)


# --------------------------------------------------------------------------
# 7. A contextual generic secret assignment in HTML/JS DOES halt
# --------------------------------------------------------------------------
def t_contextual():
    body = ("<html><script>var apiKey = \"" + FAKE_LONG + "\";</script>"
            + "y" * 2000 + "</html>")
    halting, _, _, _ = S.analyze("app.html", body.encode())
    ok_html = "contextual-secret" in halting
    # and in a plain config too, where nothing is "generated"
    h2, _, _, _ = S.analyze("settings.conf", ("client_secret: " + FAKE_LONG + "\n").encode())
    return ok_html and "contextual-secret" in h2


case("7  a contextual secret assignment in HTML/JS and in config DOES halt", t_contextual)


# --------------------------------------------------------------------------
# 8. Non-UTF-8 input reported, with raw-byte AND printable-string checks
# --------------------------------------------------------------------------
def t_non_utf8():
    raw = b"\x00\x01\xff\xfe" + FAKE_ANT.encode() + b"\xff\x00"
    halting, _, is_utf8, _ = S.analyze("thing.pyc", raw)
    reported = is_utf8 is False
    # printable-string path alone must also work for a contextual hit
    raw2 = b"\xff\xfe\x00" + ("token=" + FAKE_LONG).encode() + b"\x00\xff"
    h2, _, u2, _ = S.analyze("other.pyc", raw2)
    return reported and "sk-ant" in halting and u2 is False and "contextual-secret" in h2


case("8  non-UTF-8 input is reported and gets raw-byte + printable-string checks",
     t_non_utf8)


# --------------------------------------------------------------------------
# 9. A git object read failure HALTs
# --------------------------------------------------------------------------
def t_git_read_failure():
    with tempfile.TemporaryDirectory() as d:
        r = make_repo(pathlib.Path(d))
        (r / "a.txt").write_text("x")
        commit(r, "c1")
        rep = S.Report()
        S.scan_git(str(r), ["HEAD"], rep, extra_oids=["0" * 40])
        return rep.failed and any("cat-file" in why for _, why in rep.read_failed)


case("9  a git object read failure HALTs", t_git_read_failure)


# --------------------------------------------------------------------------
# 10. No matched value appears in stdout, stderr or a written report
# --------------------------------------------------------------------------
def t_no_value_printed():
    with tempfile.TemporaryDirectory() as d:
        p = pathlib.Path(d) / "leaky.txt"
        p.write_text(f"authorization = {FAKE_ANT}\nclient_secret = {FAKE_LONG}\n")
        code, out = run_cli(str(p))
        return code == S.HALT and FAKE_ANT not in out and FAKE_LONG not in out


case("10 no matched value appears in stdout or stderr", t_no_value_printed)


# --------------------------------------------------------------------------
# Structural guarantees the previous generation violated
# --------------------------------------------------------------------------
case("EXTRA sha256 hex is excluded structurally, not by allowlist",
     lambda: S.analyze("m.txt", (("a" * 0) + "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855").encode())[0] == set())
case("EXTRA a dash-separated path slug does not halt",
     lambda: not S.analyze("x.py", b'D = "-Users-marco-Documents-GitHub-claude-code-my-workflow-and-more-words"')[0])
case("EXTRA the silent-skip branch is gone from the source",
     lambda: "except OSError:\n            continue" not in (HERE / "scan_for_secrets.py").read_text())
def t_no_lossy_read_in_code():
    """The old lossy read must be gone from EXECUTABLE code. The module docstring
    names it deliberately, to record why this generation exists, so grepping the
    whole file would fail on the explanation rather than on the defect."""
    import ast
    src = (HERE / "scan_for_secrets.py").read_text()
    tree = ast.parse(src)
    body = tree.body[1:] if (tree.body and isinstance(tree.body[0], ast.Expr)
                             and isinstance(tree.body[0].value, ast.Constant)) else tree.body
    code = "\n".join(ast.unparse(n) for n in body)
    return 'errors="replace"' not in code and "errors='replace'" not in code


case("EXTRA the lossy read is absent from executable code (docstring may name it)",
     t_no_lossy_read_in_code)


# ==========================================================================
# batch-check validation. Every one of these silently shrank coverage before.
# ==========================================================================
def _repo_with(n: int, d: str):
    r = make_repo(pathlib.Path(d))
    for i in range(n):
        (r / f"f{i}.txt").write_text(f"content {i}\n")
    commit(r, "c")
    return r


def _with_patched_batch_check(mutate):
    """Patch ONLY the --batch-check invocation; everything else runs for real."""
    real = subprocess.run

    def fake(cmd, *a, **k):
        out = real(cmd, *a, **k)
        if isinstance(cmd, list) and "--batch-check" in cmd:
            mutate(out)
        return out
    return real, fake


def _expect_coverage_failure(mutate) -> bool:
    with tempfile.TemporaryDirectory() as d:
        r = _repo_with(5, d)
        real, fake = _with_patched_batch_check(mutate)
        subprocess.run_backup = real
        import builtins  # noqa: F401
        subprocess.run = fake
        try:
            S.git_blobs(str(r), ["HEAD"])
            return False                      # no failure raised -> defect present
        except S.CoverageFailure:
            return True
        finally:
            subprocess.run = real


def _mut_nonzero(out):
    out.returncode = 128
    out.stdout = ""


def _mut_truncate(out):
    out.stdout = "\n".join(out.stdout.splitlines()[:2]) + "\n"


def _mut_duplicate(out):
    lines = out.stdout.splitlines()
    out.stdout = "\n".join(lines + [lines[0]]) + "\n"


def _mut_unexpected(out):
    out.stdout = out.stdout + "0" * 40 + " blob 12\n"


def _mut_malformed(out):
    lines = out.stdout.splitlines()
    lines[0] = lines[0].split()[0]            # oid only, no type or size
    out.stdout = "\n".join(lines) + "\n"


def _mut_unknown_type(out):
    lines = out.stdout.splitlines()
    f = lines[0].split()
    lines[0] = f"{f[0]} widget {f[2]}"
    out.stdout = "\n".join(lines) + "\n"


def _mut_missing(out):
    lines = out.stdout.splitlines()
    lines[0] = f"{lines[0].split()[0]} missing"
    out.stdout = "\n".join(lines) + "\n"


case("11 batch-check NONZERO EXIT is a coverage failure",
     lambda: _expect_coverage_failure(_mut_nonzero))
case("12 batch-check TRUNCATED output is a coverage failure",
     lambda: _expect_coverage_failure(_mut_truncate))
case("13 batch-check DUPLICATE response is a coverage failure",
     lambda: _expect_coverage_failure(_mut_duplicate))
case("14 batch-check UNEXPECTED object is a coverage failure",
     lambda: _expect_coverage_failure(_mut_unexpected))
case("15 batch-check MALFORMED response is a coverage failure",
     lambda: _expect_coverage_failure(_mut_malformed))
case("16 batch-check UNKNOWN object type is a coverage failure",
     lambda: _expect_coverage_failure(_mut_unknown_type))
case("17 batch-check MISSING object is a coverage failure",
     lambda: _expect_coverage_failure(_mut_missing))


def t_exact_positive():
    """Unmutated output: every enumerated object answered exactly once, and the
    blob count equals an independent ls-tree count."""
    with tempfile.TemporaryDirectory() as d:
        r = _repo_with(5, d)
        blobs = S.git_blobs(str(r), ["HEAD"])
        oids = [o for o, _ in blobs]
        indep = {l.split()[2] for l in git(r, "ls-tree", "-r", "HEAD").stdout.splitlines()
                 if len(l.split()) >= 4 and l.split()[1] == "blob"}
        return len(oids) == len(set(oids)) == len(indep) == 5 and set(oids) == indep


case("18 exact positive: one response per object, count matches ls-tree", t_exact_positive)


# ==========================================================================
# Informational classification must be stored, not inferred by the label
# ==========================================================================
def t_plain_text_informational():
    rep = S.Report()
    rep.add("notes.txt", f"value: {FAKE_LONG}\n".encode())
    return (rep.informational_plain == {"notes.txt": 1}
            and rep.informational_generated == {}
            and not rep.failed)


case("19 a plain NON-generated file with an opaque value is informational-other",
     t_plain_text_informational)


def t_generated_informational():
    body = "<html><script>var d=\"" + FAKE_LONG + "\";</script>" + "x" * 2000 + "</html>"
    rep = S.Report()
    rep.add("page.html", body.encode())
    return (rep.informational_generated == {"page.html": 1}
            and rep.informational_plain == {}
            and not rep.failed)


case("20 generated HTML with the same value is informational-generated",
     t_generated_informational)


def t_labels_are_true():
    """Every emitted category label must be supported by the stored data."""
    body = "<html><script>var d=\"" + FAKE_LONG + "\";</script>" + "x" * 2000 + "</html>"
    rep = S.Report()
    rep.add("notes.txt", f"value: {FAKE_LONG}\n".encode())
    rep.add("page.html", body.encode())
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        S.emit(rep)
    out = buf.getvalue()
    return ("informational, generated  : 1" in out
            and "informational, other      : 1" in out
            and "GENERATED objects" in out
            and "NON-GENERATED objects" in out
            and "informational (generated) :" not in out)


case("21 emitted category labels are literally true (generated vs other split)",
     t_labels_are_true)


# ==========================================================================
# Symlinks — the registered rule: never followed
# ==========================================================================
def t_symlink_inside_root():
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d) / "root"
        root.mkdir()
        (root / "real.txt").write_text("harmless\n")
        (root / "link.txt").symlink_to(root / "real.txt")
        rep = S.Report()
        S.scan_files([root], rep)
        # two entries discovered (real file + link); the link is recorded as
        # not-followed, and its TARGET STRING was scanned as its own unit, so
        # read_ok counts both without following the link.
        return (len(rep.links_not_followed) == 1
                and not rep.read_failed
                and rep.discovered == 2
                and rep.read_ok == 2)


def t_symlink_escapes_root():
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d) / "root"
        root.mkdir()
        outside = pathlib.Path(d) / "outside.txt"
        outside.write_text(f"authorization = {FAKE_ANT}\n")
        (root / "escape.txt").symlink_to(outside)
        rep = S.Report()
        S.scan_files([root], rep)
        # not followed, and flagged as a coverage failure rather than read through
        escaped = any("OUTSIDE the scan root" in why for _, why in rep.read_failed)
        leaked = any("sk-ant" in v for v in rep.halting.values())
        return escaped and rep.failed and not leaked


case("22 a symlink whose target is INSIDE the root is recorded, not followed",
     t_symlink_inside_root)
case("23 a symlink ESCAPING the root is a coverage failure, never followed",
     t_symlink_escapes_root)

print()
print(f"  {PASS}/{PASS + FAIL} cases behaved as specified")
for f in FAILED:
    print(f"    FAILED: {f}")
sys.exit(0 if FAIL == 0 else 1)
