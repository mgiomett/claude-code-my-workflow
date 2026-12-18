#!/usr/bin/env python3
"""
drive_guard: approval-gated writes to cloud-storage folders (PreToolUse hook).

Google Drive and Dropbox live under ~/Library/CloudStorage. By default nothing
there is writable by Claude. A folder becomes writable only after the user
approves it in a native macOS dialog, which Claude can neither see nor answer.
Approvals persist until revoked. Everything else under ~/Library is denied, which
backs up the generated per-folder deny rules in ~/.claude/settings.json.

Decisions (stdout JSON, exit 0):
  * file tools (Write/Edit/MultiEdit/NotebookEdit) may get allow / ask / deny
  * Bash and the Terminal-panel tool NEVER get "allow": a hook allow would also
    skip Claude Code's own .git/.claude protection. They get deny / ask / no
    decision, and the blanket Bash allow runs whatever is left.

This is a guard against accidents and unsophisticated injection, not a security
boundary against a determined process: Claude has blanket Bash, and a script
that opens files itself is invisible to any hook.

Wiring (installed by apply_drive_settings.py, exec form, fail-closed):
  "command": "/usr/bin/python3",
  "args": ["-I", "<home>/.claude/guardrails/bin/drive_guard.py"],
  "timeout": 150, "onFailure": "block"

Terminal CLI for the user (state-changing commands need an interactive terminal):
  drive_guard.py list
  drive_guard.py revoke <folder>
  drive_guard.py --test-dialog        (shows a dialog, records nothing)

Written for the macOS system Python (3.9). No third-party imports.
"""

from __future__ import annotations

import fcntl
import json
import os
import pwd
import re
import shlex
import signal
import subprocess
import sys
import time
import traceback
import unicodedata

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

BUDGET_SECONDS = 140          # whole exchange; hook timeout is 150
RESOLVE_TIMEOUT = 5.0         # File Provider can stall when a cloud is offline
DIALOG_MAX_GIVEUP = 90
SECOND_SHOWING_MIN_LEFT = 30
COOLDOWN_SECONDS = 120        # after an explicit "Don't allow" only
IDLE_LIMIT_SECONDS = 600
FATIGUE_MAX_PER_HOUR = 6

OSASCRIPT = "/usr/bin/osascript"
IOREG = "/usr/sbin/ioreg"

GOOGLE_STUBS = {".gdoc", ".gsheet", ".gslides", ".gdraw", ".gform", ".gmap",
                ".gsite", ".gjam", ".gscript"}
PROVIDER_WORDS = ("dropbox", "cloudstorage", "googledrive", "google drive",
                  "il mio drive", "my drive", "drive condivisi", "shared drives")
SHORTCUT_CONTAINER = ".shortcut-targets-by-id"

# Names of the Google Drive folder that holds shared drives (it can't hold files).
SHARED_CONTAINERS = {"shared drives", "drive condivisi", "unidades compartidas",
                     "drives partagés", "geteilte ablagen", "gedeelde drives",
                     "drives compartilhados", "drives partilhados", "dyski współdzielone",
                     "共享云端硬盘", "共用雲端硬碟", "共有ドライブ", "공유 드라이브"}

SEGMENT_OPS = {";", "&&", "||", "|", "&", "|&", "\n", "(", ")", ";;", ";&", ";;&"}
REDIRECT_WRITE_OPS = {">", ">>", "&>", "&>>", ">|", "<>", ">&", ">!", ">>!"}   # >! is zsh
REDIRECT_READ_OPS = {"<", "<<<", "<&"}
HEREDOC_OPS = {"<<", "<<-"}
OPERATORS = sorted([";;&", "&>>", "<<-", "<<<", "&&", "||", "|&", ";;", ";&", ">>", "&>",
                    ">|", "<>", "<&", ">&", "<<", ";", "&", "|", "(", ")", "<", ">",
                    ">>!", ">!"],
                   key=len, reverse=True)
RESERVED = {"{", "}", "if", "then", "else", "elif", "fi", "do", "done", "while", "until",
            "!", "esac", "coproc"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}

# A path standing for "something inside this folder" (a glob, a brace, or a
# value the guard can't know). It is strictly inside its folder, which is what
# coverage needs, and never exists.
GLOB_MARK = "__drive_guard_glob__"

# Commands treated as read-only, with the options that would make them write or
# run code. A segment is read-only only if its command is here, it uses none of
# those options (bundled short flags and abbreviated long options included), it
# has no write redirect and no leading VAR=value.
READONLY = {
    "ls": (), "cat": (), "head": (), "tail": (), "wc": (), "stat": (),
    "diff": ("--output",), "pwd": (), "echo": (), "printf": (), "which": (),
    "basename": (), "dirname": (), "realpath": (), "readlink": (), "cut": (),
    "jq": (), "du": (), "md5": (), "shasum": (), "tr": (), "nl": (),
    "sort": ("-o", "--output", "--compress-program"), "tree": ("-o", "-R"),
    "find": ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint",
             "-fprint0", "-fls", "-fprintf"),
    "bfs": ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint",
            "-fprint0", "-fls", "-fprintf"),
    "grep": ("--save-config", "--filter"), "ugrep": ("--save-config", "--filter"),
    "egrep": (), "fgrep": (), "rg": ("--pre",),
    "less": ("-o", "-O", "--log-file", "--LOG-FILE"), "file": ("-C",),
    "cd": (), "pushd": (), "popd": (), "true": (), "false": (), "test": (),
    "[": (), "export": (), "type": (), "command": ("-p",), "printenv": (),
    "date": (), "whoami": (), "uname": (), "id": (), "env": None,
}
# git commands that can't run a program from a (possibly synced) .git/config:
# diff, show, blame, describe --dirty and ls-files -m can run core.fsmonitor,
# diff.external or a textconv filter, like git status, so they are not here.
GIT_READONLY = {"log", "shortlog", "rev-parse", "cat-file", "ls-tree", "config"}
GIT_READONLY_FORBIDDEN = ("--output", "--ext-diff", "--textconv", "--patch", "-p", "-u",
                          "--word-diff", "--color-words", "--cc", "-L", "--filters")

# Wrappers that run the rest of the line as a command, with their options that
# take a value.
WRAPPER_ARGS = {
    "time": set(), "nohup": set(), "command": set(), "builtin": set(), "exec": {"-a"},
    "nice": {"-n"}, "caffeinate": {"-t", "-w"}, "stdbuf": {"-i", "-o", "-e"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "env": {"-u", "-P", "-S", "-C", "--unset", "--chdir", "--split-string"},
    "arch": set(), "flock": {"-w", "-E", "--timeout", "--conflict-exit-code"},
    "xargs": {"-I", "-L", "-n", "-P", "-s", "-E", "-d", "-a", "-J", "-R", "-S",
              "--max-args", "--max-procs", "--arg-file", "--delimiter", "--replace"},
}

# Commands whose operands are known to be written.
ALL_OPERANDS_WRITE = {"rm", "rmdir", "unlink", "touch", "mkdir", "truncate",
                      "chmod", "chflags", "chown", "chgrp", "tee", "shred", "srm",
                      "xattr", "gzip", "gunzip", "bzip2", "bunzip2", "xz", "unxz",
                      "zstd", "unzstd", "dos2unix", "unix2dos"}
DEST_LAST = {"cp", "ditto", "install", "ln", "rsync", "scp"}
TREE_FLAG_COMMANDS = {"rm", "chmod", "chflags", "chown", "chgrp", "cp", "rsync", "xattr"}
TREE_OPTS = {"-r", "-R", "--recursive", "--delete", "--delete-before", "--delete-after",
             "--delete-during", "--delete-delay", "--delete-excluded"}

# Options whose value is a path that gets written.
_LATEX_OUT = {"-output-directory", "--output-directory", "-aux-directory", "--aux-directory"}
WRITE_OPTS = {
    "curl": {"-o", "--output", "--output-dir", "-c", "--cookie-jar", "-D", "--dump-header",
             "--trace", "--trace-ascii", "--stderr", "--etag-save", "--hsts", "--alt-svc"},
    "wget": {"-O", "--output-document", "-P", "--directory-prefix", "-o", "--output-file",
             "-a", "--append-output"},
    "unzip": {"-d"}, "tar": {"-C", "--directory", "-f", "--file"},
    "bsdtar": {"-C", "--directory", "-f", "--file"}, "gtar": {"-C", "--directory", "-f", "--file"},
    "sort": {"-o", "--output"}, "tree": {"-o"},
    "pandoc": {"-o", "--output", "--extract-media"}, "patch": {"-o", "--output"},
    "rsync": {"--backup-dir", "--log-file", "--partial-dir", "--temp-dir", "-T",
              "--write-batch", "--only-write-batch"},
    "latexmk": {"-outdir", "-auxdir", "-output-directory", "-aux-directory", "-out2dir"},
    "pdflatex": _LATEX_OUT, "xelatex": _LATEX_OUT, "lualatex": _LATEX_OUT, "latex": _LATEX_OUT,
    "quarto": {"-o", "--output", "--output-dir"}, "jupyter": {"--output-dir", "--output"},
    "pip": {"-t", "--target", "--prefix", "--root", "-d", "--dest", "--src"},
    "pip3": {"-t", "--target", "--prefix", "--root", "-d", "--dest", "--src"},
    "npm": {"--prefix"}, "cmake": {"-B"},
}
# Options whose value is the folder the command runs in.
DIR_OPTS = {"make": {"-C", "--directory"}, "gmake": {"-C", "--directory"}}
# Other options that take a value (so the value isn't mistaken for an operand,
# and bundled short flags are split correctly).
ARG_OPTS = {
    "cp": {"-t", "--target-directory", "-S", "--suffix"},
    "mv": {"-t", "--target-directory", "-S", "--suffix"},
    "ln": {"-t", "--target-directory", "-S", "--suffix"},
    "install": {"-m", "-o", "-g", "-t", "-S", "-B", "-f", "-M"},
    "rsync": {"--exclude", "--include", "--exclude-from", "--include-from", "--filter", "-f",
              "-e", "--rsh", "--files-from", "--compare-dest", "--link-dest", "--copy-dest",
              "--chmod", "--chown", "--timeout", "--bwlimit", "--max-size", "--min-size",
              "--port", "--password-file", "--out-format", "--suffix", "--rsync-path", "-M",
              "--remote-option", "--info", "--debug", "--iconv", "--checksum-choice",
              "--compress-choice", "--usermap", "--groupmap", "--sockopts", "--contimeout",
              "--address", "--protocol", "--outbuf", "--modify-window", "--max-delete",
              "--block-size", "--skip-compress", "--stop-after", "--stop-at", "--read-batch",
              "--log-file-format", "--compress-level", "--max-alloc", "--early-input"},
    "scp": {"-i", "-P", "-o", "-F", "-c", "-l", "-S", "-J", "-D", "-X"},
    "ditto": {"--arch", "--bom"},
    "touch": {"-r", "-d", "-t", "-A"}, "mkdir": {"-m", "--mode"},
    "truncate": {"-s", "-r", "--size", "--reference"},
    "sed": {"-e", "-f", "--expression", "--file", "-l"},
    "gsed": {"-e", "-f", "--expression", "--file", "-l"},
    "perl": {"-e", "-E", "-I", "-M", "-m", "-x"},
    "sort": {"-k", "--key", "-t", "--field-separator", "-S", "--buffer-size", "-T",
             "--temporary-directory", "--batch-size", "--files0-from", "--random-source",
             "--parallel"},
    "tree": {"-L", "-P", "-I", "-H", "-T", "--charset", "--filelimit", "--timefmt", "--sort"},
    "less": {"-b", "-h", "-j", "-k", "-p", "-P", "-t", "-T", "-x", "-y", "-z"},
    "grep": {"-e", "-f", "-m", "-A", "-B", "-C", "-d", "-D", "--include", "--exclude",
             "--exclude-dir", "--regexp", "--file", "--max-count", "--context", "--label"},
    "ugrep": {"-e", "-f", "-m", "-A", "-B", "-C", "-d", "-D", "--include", "--exclude",
              "--exclude-dir", "--regexp", "--file", "--max-count", "--context", "--label"},
    "rg": {"-e", "-f", "-g", "--glob", "-t", "--type", "-T", "--type-not", "-m", "-A", "-B",
           "-C", "-M", "--pre-glob", "-r", "--replace", "-j", "--threads", "--max-depth",
           "-d", "--sort", "--sortr", "--colors", "-E", "--encoding", "--ignore-file"},
    "diff": {"-x", "-X", "-I", "-F", "-L", "--label", "-C", "-U", "-W", "--to-file",
             "--from-file", "-S"},
    "file": {"-m", "-e", "-F", "-f", "-P", "-M"},
    "head": {"-n", "-c"}, "tail": {"-n", "-c", "-b"}, "cut": {"-d", "-f", "-c", "-b"},
    "du": {"-d", "-B", "-t", "--max-depth", "--exclude", "-I"},
    "stat": {"-f", "-t", "-c", "--format", "--printf"},
    "curl": {"-H", "--header", "-d", "--data", "--data-raw", "--data-binary",
             "--data-urlencode", "-X", "--request", "-u", "--user", "-A", "--user-agent",
             "-e", "--referer", "-b", "--cookie", "-K", "--config", "-T", "--upload-file",
             "-F", "--form", "-w", "--write-out", "-m", "--max-time", "--connect-timeout",
             "-x", "--proxy", "-r", "--range", "--retry", "-E", "--cert", "--key",
             "--cacert", "-Y", "-y", "-z", "--resolve", "--limit-rate", "-C",
             "--continue-at", "--max-filesize", "--url"},
    "wget": {"-U", "--user-agent", "-t", "--tries", "-T", "--timeout", "-e", "--execute",
             "--header", "-i", "--input-file", "-l", "--level", "-A", "-R", "-w", "--wait",
             "-Q", "--quota", "--post-data", "--post-file", "--user", "--password", "-B",
             "--base", "-D", "--domains", "-X", "-I"},
    "unzip": {"-x", "-P"},
    "tar": {"-T", "--files-from", "-X", "--exclude-from", "--exclude", "-b", "-s",
            "--strip-components", "--format", "--options", "-I", "--use-compress-program"},
    "git": {"-m", "--message", "-F", "--file", "-C", "-c", "--author", "--date", "-b", "-B",
            "--branch", "--depth", "--reference", "--template", "--separate-git-dir", "-o",
            "--origin", "--output", "--output-directory", "--format", "--pretty", "-n",
            "--since", "--until", "--grep", "-S", "-G", "--prefix", "--remote", "-t",
            "--track", "--onto", "-X", "--strategy-option", "-s", "--strategy",
            "--trailer", "--cleanup", "--fixup", "--squash", "--reuse-message",
            "--reedit-message", "--exec", "-x"},
    "bash": {"-c", "-o", "-O", "--rcfile", "--init-file"}, "sh": {"-c", "-o", "-O"},
    "zsh": {"-c", "-o"}, "dash": {"-c", "-o"}, "ksh": {"-c", "-o"},
}
# find predicates that select entries, so the starting folder itself is not hit.
FIND_FILTERS = {"-name", "-iname", "-path", "-ipath", "-wholename", "-regex", "-iregex",
                "-type", "-newer", "-mtime", "-mmin", "-size", "-empty", "-user", "-perm",
                "-links", "-inum", "-samefile", "-atime", "-ctime", "-amin", "-cmin",
                "-mindepth"}
# Commands that only read a heredoc as data (its body is not code).
DATA_SINKS = {"cat", "tee", "wc", "head", "tail", "grep", "sort", "uniq", "tr", "cut",
              "column", "fold", "fmt", "pbcopy", "less", "more", "base64", "md5",
              "shasum", "xxd", "od", "diff", "dd", "git", "gh", "pbcopy"}
# Options whose value is program code (python -c, Rscript -e, ...).
CODE_FLAGS = {"-e", "-E", "-c", "--eval", "--command", "--exec", "-r"}

# $NAME, ${NAME}, ${NAME:-word} ${NAME-word} ${NAME:=word} ${NAME:?msg} ${NAME:+word},
# ${NAME%x} ${NAME#x} ... (groups: braced name, op, word, trim op, plain name)
_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-=?+])([^}]*)|([%#/^,]{1,2})[^}]*)?\}"
                     r"|\$([A-Za-z_][A-Za-z0-9_]*)")
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")


def _dumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False)


# --------------------------------------------------------------------------- #
# A small bash lexer
# --------------------------------------------------------------------------- #

class Op(str):
    """An operator token (as opposed to a word that happens to read '&&')."""


def _balanced(text: str, i: int, open_ch: str, close_ch: str) -> int:
    """text[i] == open_ch. Index just past the matching close_ch (or len)."""
    depth, j, n = 0, i, len(text)
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == "'":
            k = text.find("'", j + 1)
            j = n if k < 0 else k + 1
            continue
        if c == '"':
            j += 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            j += 1
            continue
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return n


def _backtick_end(text: str, i: int) -> int:
    j, n = i + 1, len(text)
    while j < n:
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == "`":
            return j + 1
        j += 1
    return n


def lex(text: str):
    """Tokenize a command line the way bash reads it, closely enough for the guard.

    Returns (tokens, bodies, subs):
      tokens  words (str, quotes removed) and operators (Op)
      bodies  heredoc bodies, in the order of their << operators, read raw
      subs    the inner text of $(...), `...`, <(...), >(...), checked recursively
    Backslash-newline joins lines; a # starting a word begins a comment; an
    unquoted all-digit word right before < or > is a file descriptor. Never raises.
    """
    toks, bodies, subs = [], [], []
    pending = []                      # [(delimiter, strip_tabs)]
    st = {"word": [], "in": False, "quoted": False, "delim": None}
    i, n = 0, len(text)

    def put(s, quoted=False):
        st["word"].append(s)
        st["in"] = True
        st["quoted"] = st["quoted"] or quoted

    def flush():
        if st["in"]:
            w = "".join(st["word"])
            toks.append(w)
            if st["delim"] is not None:
                pending.append((w, st["delim"], st["quoted"]))
                st["delim"] = None
        st["word"], st["in"], st["quoted"] = [], False, False

    while i < n:
        c = text[i]
        if c == "\\":
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
                continue
            if i + 1 < n:
                put(text[i + 1], True)
            i += 2
            continue
        if c == "'":
            k = text.find("'", i + 1)
            k = n if k < 0 else k
            put(text[i + 1:k], True)
            i = k + 1
            continue
        if c == '"':
            j, buf = i + 1, []
            while j < n and text[j] != '"':
                ch = text[j]
                if ch == "\\" and j + 1 < n:
                    nx = text[j + 1]
                    if nx == "\n":
                        j += 2
                        continue
                    if nx in '"\\$`':
                        buf.append(nx)
                        j += 2
                        continue
                    buf.append(ch)
                    j += 1
                    continue
                if ch == "$" and text[j + 1:j + 2] == "(":
                    e = _balanced(text, j + 1, "(", ")")
                    if not text.startswith("((", j + 1):
                        subs.append(text[j + 2:e - 1])
                    buf.append(text[j:e])
                    j = e
                    continue
                if ch == "`":
                    e = _backtick_end(text, j)
                    subs.append(text[j + 1:e - 1])
                    buf.append(text[j:e])
                    j = e
                    continue
                buf.append(ch)
                j += 1
            put("".join(buf), True)
            i = j + 1
            continue
        if c == "$" and text[i + 1:i + 2] in ("(", "{") and i + 1 < n:
            if text[i + 1] == "(":
                e = _balanced(text, i + 1, "(", ")")
                if not text.startswith("((", i + 1):
                    subs.append(text[i + 2:e - 1])
            else:
                e = _balanced(text, i + 1, "{", "}")
            put(text[i:e])
            i = e
            continue
        if c == "$" and text[i + 1:i + 2] == "'":
            j = i + 2
            while j < n and text[j] != "'":
                j += 2 if text[j] == "\\" else 1
            put(text[i:j + 1], True)          # kept raw: treated as unknown
            i = j + 1
            continue
        if c == "`":
            e = _backtick_end(text, i)
            subs.append(text[i + 1:e - 1])
            put(text[i:e])
            i = e
            continue
        if c == "#" and not st["in"]:
            k = text.find("\n", i)
            i = n if k < 0 else k
            continue
        if c in " \t\r":
            flush()
            i += 1
            continue
        if (c in "<>" or (c == "=" and not st["in"])) and text[i + 1:i + 2] == "(":
            e = _balanced(text, i + 1, "(", ")")        # <(…) >(…) and zsh =(…)
            subs.append(text[i + 2:e - 1])
            put(text[i:e])
            i = e
            continue
        if c == "(" and text[i + 1:i + 2] == "(" and not st["in"]:
            # (( arithmetic )) - or a nested subshell: either way its text is
            # scanned as a command of its own, so "1 << 2" never opens a heredoc here
            flush()
            e = _balanced(text, i, "(", ")")
            subs.append(text[i + 1:e - 1])
            toks.append(Op(";"))
            i = e
            continue
        if c == "\n" or c in "();<>|&":
            if c in "<>" and st["in"] and not st["quoted"] and "".join(st["word"]).isdigit():
                st["word"], st["in"] = [], False          # file descriptor number
            flush()
            if c == "\n":
                toks.append(Op("\n"))
                i += 1
                while pending:
                    delim, strip, dq = pending.pop(0)
                    lines = []
                    while i < n:
                        k = text.find("\n", i)
                        if k < 0:
                            line, i = text[i:], n
                        else:
                            line, i = text[i:k], k + 1
                        if (line.lstrip("\t") if strip else line) == delim:
                            break
                        lines.append(line)
                    body = "\n".join(lines)
                    bodies.append(body)
                    if not dq:                    # bash expands $(...) in unquoted bodies
                        subs.extend(_substitutions(body))
                continue
            op = next(o for o in OPERATORS if text.startswith(o, i))
            toks.append(Op(op))
            i += len(op)
            if op in HEREDOC_OPS:
                st["delim"] = (op == "<<-")
            continue
        put(c)
        i += 1
    flush()
    while pending:
        pending.pop(0)
        bodies.append("")
    return toks, bodies, subs


def _substitutions(text: str):
    """Inner text of every $(...) and `...` in text (heredoc bodies)."""
    out, i, n = [], 0, len(text)
    while i < n:
        if text.startswith("$((", i):
            i = _balanced(text, i + 1, "(", ")")
            continue
        if text.startswith("$(", i):
            e = _balanced(text, i + 1, "(", ")")
            out.append(text[i + 2:e - 1])
            i = e
            continue
        if text[i] == "`":
            e = _backtick_end(text, i)
            out.append(text[i + 1:e - 1])
            i = e
            continue
        i += 2 if text[i] == "\\" else 1
    return out


def _strip_subs(text: str) -> str:
    """text without its $(...) and `...` parts (those are scanned on their own)."""
    if "$(" not in text and "`" not in text:
        return text
    out, i, n = [], 0, len(text)
    while i < n:
        if text.startswith("$(", i):
            i = _balanced(text, i + 1, "(", ")")
            out.append(" ")
            continue
        if text[i] == "`":
            i = _backtick_end(text, i)
            out.append(" ")
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


_BRACE_RE = re.compile(r"(?<!\$)\{([^{}$]*,[^{}$]*)\}")


def _braces(word: str, limit: int = 64):
    """Bash brace expansion of comma lists: a{b,c}d -> abd acd."""
    out, work = [], [word]
    while work and len(out) < limit:
        x = work.pop(0)
        m = _BRACE_RE.search(x)
        if not m:
            out.append(x)
            continue
        for part in m.group(1).split(","):
            work.append(x[:m.start()] + part + x[m.end():])
    return out + work[:max(0, limit - len(out))]


PROGRAMS = {"awk", "gawk", "nawk", "mawk", "sed", "gsed", "perl"}
TAR = {"tar", "bsdtar", "gtar"}
_PROGRAM_WRITES = {
    "awk": r">|\|\s*[\"\w]|system\s*\(|fflush|close\s*\(",
    "sed": r"(?:^|[;\n{}])\s*[\d,$/]*\s*[wWe](?:\s|$)|[/|#,!@][gpiImMe0-9]*[we](?:\s|;|$)",
    "perl": r"open|system|exec|`|qx|unlink|rename|mkdir|rmdir|print\s*\{|>\s*['\"$]",
}


def _program_outputs(name: str, prog: str):
    """Files an awk/sed program names as outputs (print > "f", w f)."""
    if "awk" in name:
        return re.findall(r">>?\s*\"([^\"]+)\"", prog)
    if "sed" in name:
        return [m.strip() for m in re.findall(r"(?:^|[;\n{}]|[/|#,!@][gpiImM0-9]*)\s*[wW]\s+([^;\n}]+)",
                                              prog)]
    return []


def _program_writes(name: str, prog: str) -> bool:
    key = "awk" if "awk" in name else ("sed" if "sed" in name else "perl")
    return re.search(_PROGRAM_WRITES[key], prog) is not None


def _opt_matches(o: str, f: str) -> bool:
    """o is option f, or an unambiguous-looking abbreviation of long option f."""
    return o == f or (f.startswith("--") and o.startswith("--") and len(o) >= 3
                      and f.startswith(o))


def _opt_in(o: str, opts) -> bool:
    return any(_opt_matches(o, f) for f in opts)


def parse_args(name: str, plain):
    """Split arguments into operands and (option, value-or-None) pairs.
    Handles --opt=value, -opt=value, bundled short flags (-sSLo FILE, -uo FILE,
    -oFILE), options known to take a value, abbreviated long options, and --."""
    argopts = ARG_OPTS.get(name, set()) | WRITE_OPTS.get(name, set()) | \
        DIR_OPTS.get(name, set())
    long_argopts = [f for f in argopts if f.startswith("--")]
    ops, optvals = [], []
    k, end = 0, False
    while k < len(plain):
        a = plain[k]
        if end or a == "-" or not a.startswith("-"):
            ops.append(a)
            k += 1
            continue
        if a == "--":
            end = True
            k += 1
            continue
        if "=" in a:
            o, v = a.split("=", 1)
            optvals.append((o, v))
            k += 1
            continue
        if a in argopts or (a.startswith("--") and any(_opt_matches(a, f) for f in long_argopts)):
            optvals.append((a, plain[k + 1] if k + 1 < len(plain) else ""))
            k += 2
            continue
        if a.startswith("--"):
            optvals.append((a, None))
            k += 1
            continue
        letters = a[1:]
        for idx, L in enumerate(letters):
            if "-" + L in argopts:
                rest = letters[idx + 1:]
                if rest:
                    optvals.append(("-" + L, rest))
                else:
                    optvals.append(("-" + L, plain[k + 1] if k + 1 < len(plain) else ""))
                    k += 1
                break
            optvals.append(("-" + L, None))
        k += 1
    return ops, optvals


def _pathlike(w: str) -> bool:
    return "/" in w or w.startswith(("~", ".", "$"))


def _basename(src: str) -> str:
    b = os.path.basename(src.rstrip("/"))
    if not b or b in (".", "..") or any(ch in b for ch in "*?[{$`"):
        return GLOB_MARK
    return b


class _Scan:
    """Everything collected from one shell command, before any decision."""

    def __init__(self):
        self.writes = []          # (path, as_dir_op, into) into = (names, src_paths) | None
        self.mentions = []        # paths of unknown role (reads, mostly)
        self.nonro = []           # candidate folders of each non-read-only command
        self.unknown_cwd = False
        self.blobs = []           # (text, is_code): words and bodies for the text check
        self.links = {}           # ln -s made earlier in the same command: link -> target
        self.xargs = False
        self.xargs_tree = False
        self.pathlike = []        # every path-like operand (for xargs)
        self.stdin_shell = False
        self.stdin_texts = []     # heredoc bodies and here-strings
        self.allwords = []
        self.complex = False
        # CLAUDE_CONFIG_DIR: every parsed occurrence, and those that are only a plain
        # argument of a read-only command (a search for the name, echo $VAR, ...)
        self.cfg_total = 0
        self.cfg_inert = 0
        self.exec_input = False   # xargs / eval / source run text the guard can't see


_CFG_NAME = "claude_config_dir"
# Interpreters that read their program from stdin when given no script (python3, ...).
_INTERPRETER_RE = re.compile(r"python[\d.]*|node|ruby|perl|Rscript|R|osascript|php|lua|julia")


def _cfg_count(text: str, inert: bool = False) -> int:
    """Occurrences of CLAUDE_CONFIG_DIR (any case) outside $(...) and `...`, which
    are scanned as commands of their own.
    inert=False counts every occurrence, including inside $((...)) arithmetic.
    inert=True counts only those that can't assign: never arithmetic, never
    ${CLAUDE_CONFIG_DIR:=x} / ${CLAUDE_CONFIG_DIR=x}."""
    low = _strip_subs(text).casefold()
    n = low.count(_CFG_NAME)
    if inert:
        return n - len(re.findall(r"\$\{" + _CFG_NAME + r":?=", low))
    lt = text.casefold()                     # _strip_subs dropped $((...)) too
    i = lt.find("$((")
    while i >= 0:
        e = _balanced(lt, i + 1, "(", ")")
        n += lt[i:e].count(_CFG_NAME)
        i = lt.find("$((", e)
    return n


def git_subcommand(plain):
    """Skip git's global options (-C <dir>, -c <k=v>, --git-dir=..., ...) and
    return (subcommand, its arguments)."""
    k = 0
    while k < len(plain):
        a = plain[k]
        if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
            k += 2
            continue
        if a.startswith("-"):
            k += 1
            continue
        return a, plain[k + 1:]
    return "", []


# --------------------------------------------------------------------------- #
# Resolver: realpath + stat in a child process with a hard time limit
# --------------------------------------------------------------------------- #

_RESOLVER_CODE = r"""
import json, os, sys
out = []
for p in json.load(sys.stdin):
    r = os.path.realpath(p)
    a = r
    while a != "/" and not os.path.lexists(a):
        a = os.path.dirname(a)
    rec = {"anc": a, "anc_isdir": os.path.isdir(a)}
    try:
        st = os.stat(r)
        rec.update({"real": r, "exists": True, "isdir": os.path.isdir(r),
                    "nlink": st.st_nlink})
    except OSError:
        rec.update({"real": r, "exists": False, "isdir": False, "nlink": 1})
    out.append(rec)
print(json.dumps(out))
"""

_PROBE_CODE = r"""
import json, os, sys
out = {}
for d in json.load(sys.stdin):
    out[d] = any(os.path.exists(os.path.join(d, m)) for m in (".git", ".claude"))
print(json.dumps(out))
"""


class ResolveTimeout(Exception):
    pass


def _run_child(code: str, payload, timeout: float):
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-c", code],
            input=json.dumps(payload), capture_output=True, text=True,
            timeout=timeout, env={},
        )
    except subprocess.TimeoutExpired:
        raise ResolveTimeout()
    if proc.returncode != 0:
        raise RuntimeError("resolver failed: " + proc.stderr[-400:])
    return json.loads(proc.stdout)


# --------------------------------------------------------------------------- #
# The guard
# --------------------------------------------------------------------------- #

class Decision:
    def __init__(self, kind: str, reason: str = ""):
        self.kind = kind          # "allow" | "ask" | "deny"
        self.reason = reason


class Guard:
    def __init__(self, home: str, dialog=None, idle_probe=None, now=None,
                 resolve_timeout: float = RESOLVE_TIMEOUT,
                 budget: float = BUDGET_SECONDS, user_name: str = ""):
        self.home = os.path.realpath(home)
        self.library = os.path.join(self.home, "Library")
        self.cloud = os.path.join(self.library, "CloudStorage")
        self.guard_dir = os.path.join(self.home, ".claude", "guardrails")
        self.store_path = os.path.join(self.guard_dir, "drive-approvals.json")
        self.store_lock = os.path.join(self.guard_dir, ".store.lock")
        self.dialog_lock = os.path.join(self.guard_dir, ".dialog.lock")
        self.pending_path = os.path.join(self.guard_dir, "pending.json")
        self.error_log = os.path.join(self.guard_dir, "errors.log")
        self.dialog = dialog or show_dialog
        self.idle_probe = idle_probe or mac_idle_or_locked
        self.now = now or time.time
        self.resolve_timeout = resolve_timeout
        self.started = self.now()
        self.budget = budget
        self.user_name = user_name or os.path.basename(self.home)
        self._c_cloud = self.canon(self.cloud)
        self._c_library = self.canon(self.library)

    # ---------------------------------------------------------------- paths

    @staticmethod
    def canon(path: str) -> str:
        p = re.sub(r"^/{2,}", "/", path)
        if p.startswith("/System/Volumes/Data/"):
            p = p[len("/System/Volumes/Data"):]
        p = unicodedata.normalize("NFC", p)
        return p.casefold().rstrip("/") or "/"

    def expand(self, word: str, cwd: str, variables=None):
        """A literal path (file tools, the dialog entry, the CLI): only ~, ~<user>
        and a leading $HOME are expanded. Glob characters and $ are ordinary
        characters in a file name. Lexical, as the file tools are."""
        w = word
        if w == "~" or w.startswith("~/"):
            w = self.home + w[1:]
        elif w.startswith("~"):
            m = re.match(r"~([^/]*)(.*)$", w, re.S)
            if m.group(1).casefold() == self.user_name.casefold():
                w = self.home + m.group(2)
        for form in ("${HOME}", "$HOME"):
            if w == form or w.startswith(form + "/"):
                w = self.home + w[len(form):]
        w = re.sub(r"^/{2,}", "/", w)
        if not w.startswith("/"):
            w = os.path.join(cwd, w)
        return os.path.normpath(w)

    def resolve_many(self, paths):
        """realpath/stat for many paths in one child process with a time limit."""
        if not paths:
            return {}
        uniq = sorted(set(paths))
        res = _run_child(_RESOLVER_CODE, uniq, self.resolve_timeout)
        return dict(zip(uniq, res))

    def probe_projects(self, dirs):
        if not dirs:
            return {}
        try:
            return _run_child(_PROBE_CODE, sorted(set(dirs)), self.resolve_timeout)
        except Exception:
            return {}

    # ------------------------------------------------------- classification

    def area(self, real: str) -> str:
        c = self.canon(real)
        if c == self._c_cloud or c.startswith(self._c_cloud + "/"):
            return "cloud"
        if c == self._c_library or c.startswith(self._c_library + "/"):
            return "library"
        return "other"

    def cloud_parts(self, real: str):
        c = self.canon(real)
        rest = c[len(self._c_cloud):].lstrip("/")
        return [p for p in rest.split("/") if p] if rest else []

    @staticmethod
    def provider_kind(name: str) -> str:
        if re.fullmatch(r"googledrive-[^ /()]+", name):
            return "google"
        if name == "dropbox":
            return "dropbox"
        return "unknown"

    def root_depth(self, parts) -> int:
        """Number of leading components that are roots (never approvable)."""
        if not parts:
            return 0
        kind = self.provider_kind(parts[0])
        if kind == "dropbox":
            return 1
        if kind == "google":
            if len(parts) >= 2 and parts[1] == SHORTCUT_CONTAINER:
                return 3
            return 2
        return len(parts)

    def non_approvable(self, real: str, is_target_file: bool = True) -> bool:
        parts = self.cloud_parts(real)
        if not parts:
            return True
        kind = self.provider_kind(parts[0])
        if kind == "unknown":
            return True
        if len(parts) == 1:
            return True               # an entry directly in CloudStorage
        if kind == "google" and parts[1].startswith(".") and parts[1] != SHORTCUT_CONTAINER:
            return True               # .Trash .tmp .Encrypted .mirror-symlink ...
        if kind == "dropbox" and parts[1].startswith(".dropbox"):
            return True
        return False

    def is_root(self, real: str) -> bool:
        parts = self.cloud_parts(real)
        return len(parts) <= self.root_depth(parts)

    def files_here_root(self, real_dir: str) -> bool:
        """A root whose own files may be approved ("files directly here only")."""
        parts = self.cloud_parts(real_dir)
        if not parts or self.non_approvable(real_dir + "/x"):
            return False
        kind = self.provider_kind(parts[0])
        if kind == "dropbox":
            return len(parts) == 1
        if kind == "google":                # My Drive only: not the shared-drives
            return (len(parts) == 2        # container, not the shortcut wrappers
                    and not parts[1].startswith(".")
                    and parts[1] not in SHARED_CONTAINERS)
        return False

    def dot_component(self, real: str) -> bool:
        parts = self.cloud_parts(real)
        return any(p.startswith(".") and p not in (".", "..")
                   for p in parts[self.root_depth(parts):])

    @staticmethod
    def is_stub(real: str) -> bool:
        return os.path.splitext(real)[1].casefold() in GOOGLE_STUBS

    # ---------------------------------------------------------------- store

    def _ensure_dir(self):
        os.makedirs(self.guard_dir, mode=0o700, exist_ok=True)

    def load(self) -> dict:
        empty = {"approvals": [], "cooldowns": {}, "dialogs": {}}
        try:
            with open(self.store_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                return empty
            approvals = [a for a in data.get("approvals", [])
                         if isinstance(a, dict) and isinstance(a.get("path"), str)
                         and a.get("scope") in ("recursive", "files-here")]
            cooldowns = data.get("cooldowns", {})
            dialogs = data.get("dialogs", {})
            return {"approvals": approvals,
                    "cooldowns": cooldowns if isinstance(cooldowns, dict) else {},
                    "dialogs": dialogs if isinstance(dialogs, dict) else {}}
        except FileNotFoundError:
            return empty
        except Exception:
            self.log("corrupt store treated as empty")
            return empty

    def update_store(self, mutate):
        """Read-modify-write under a short lock; atomic replace."""
        self._ensure_dir()
        with open(self.store_lock, "a") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            data = self.load()
            mutate(data)
            tmp = self.store_path + ".tmp.%d" % os.getpid()
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.store_path)

    def covered(self, real: str, data: dict, as_dir_op: bool = False) -> bool:
        """True if writing `real` is covered by an approval. A recursive approval
        of F covers everything strictly inside F. A files-here approval of F
        covers plain files directly in F (no directory operations)."""
        c = self.canon(real)
        parent = os.path.dirname(c)
        for a in data["approvals"]:
            p = a["path"]
            if a["scope"] == "recursive" and c.startswith(p + "/"):
                return True
            if a["scope"] == "files-here" and parent == p and not as_dir_op:
                return True
        return False

    def cwd_covered(self, real_dir: str, data: dict) -> bool:
        """Commands run in `real_dir` write inside it: covered if real_dir is an
        approved folder or lies inside one."""
        c = self.canon(real_dir)
        for a in data["approvals"]:
            if a["scope"] == "recursive" and (c == a["path"] or c.startswith(a["path"] + "/")):
                return True
        return False

    def in_cooldown(self, folder_real: str, data: dict) -> bool:
        c = self.canon(folder_real)
        t = self.now()
        for k, until in data["cooldowns"].items():
            try:
                if float(until) > t and (c == k or c.startswith(k + "/")):
                    return True
            except (TypeError, ValueError):
                continue
        return False

    def log(self, msg: str):
        try:
            self._ensure_dir()
            with open(self.error_log, "a", encoding="utf-8") as fh:
                fh.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), msg))
        except Exception:
            pass

    # ---------------------------------------------------------- messages

    def msg_not_approved(self, folder_real: str) -> str:
        return ("Blocked by drive-guard: the cloud folder %s is not approved for writes. "
                "Stop and tell the user. Do not try to reach this folder another way "
                "(Python, R, a script, a heredoc, a different path). The user approves "
                "folders in a Mac dialog." % self.display(folder_real))

    def display(self, real: str) -> str:
        shown = real
        if shown.startswith(self.home):
            shown = "~" + shown[len(self.home):]
        return escape_for_display(shown)

    # ------------------------------------------------------- approval flow

    def remaining(self) -> float:
        return self.budget - (self.now() - self.started)

    def suggestion(self, need_dirs, session_cwd: str) -> str:
        """The folder pre-filled in the dialog: the nearest *project* folder that
        covers all need_dirs, staying below the roots.
          1. the session's working folder, if it contains them;
          2. else the closest ancestor holding .git or .claude;
          3. else, inside a shortcut target, the shortcut's own project folder;
          4. else the folder itself."""
        common = os.path.commonpath(need_dirs) if need_dirs else ""
        if not common or self.area(common) != "cloud":
            return need_dirs[0]
        chain = []                          # common, its parent, ... (below roots)
        cur = common
        while self.area(cur) == "cloud" and not self.is_root(cur):
            chain.append(cur)
            nxt = os.path.dirname(cur)
            if nxt == cur:
                break
            cur = nxt
        if not chain:
            return common
        sc = session_cwd or ""
        if sc and self.area(sc) == "cloud" and not self.is_root(sc) \
                and (common == sc or common.startswith(sc + "/")):
            return sc
        marks = self.probe_projects(chain)
        for d in chain:                     # closest first
            if marks.get(d):
                return d
        if SHORTCUT_CONTAINER in self.canon(common):
            return chain[-1]                # first level inside the shortcut wrapper
        return common

    def request_approval(self, need_dirs, files_here: bool, session_cwd: str,
                         session_id: str, mode: str):
        """Returns (approved: bool, reason_if_denied: str)."""
        need_dirs = sorted(set(need_dirs))
        first = need_dirs[0]
        if mode == "plan":
            return False, (self.msg_not_approved(first)
                           + " (No approval dialog is shown in plan mode.)")
        data = self.load()
        if any(self.in_cooldown(d, data) for d in need_dirs):
            return False, self.msg_not_approved(first) + " (The user declined it moments ago.)"
        recent = [t for t in data["dialogs"].get(session_id, [])
                  if isinstance(t, (int, float)) and t > self.now() - 3600]
        if len(recent) >= FATIGUE_MAX_PER_HOUR:
            return False, (self.msg_not_approved(first)
                           + " (Too many approval requests this hour; continue at the Mac.)")
        try:
            away = self.idle_probe()
        except Exception:
            away = False
        if away:
            return False, (self.msg_not_approved(first)
                           + " (The Mac is locked or idle, so the user must approve at the Mac.)")

        self._ensure_dir()
        lk = open(self.dialog_lock, "a+")
        try:
            got = False
            while True:
                try:
                    fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    got = True
                    break
                except BlockingIOError:
                    pend = self._read_pending()
                    same = pend and set(pend.get("dirs", [])) & set(
                        self.canon(d) for d in need_dirs)
                    if not same:
                        return False, (self.msg_not_approved(first)
                                       + " (Another approval is pending; retry after "
                                         "the user answers it.)")
                    if self.remaining() < 5:
                        return False, self.msg_not_approved(first)
                    time.sleep(0.5)
                    data = self.load()
                    if all(self.cwd_covered(d, data) or self.covered(d + "/x", data)
                           for d in need_dirs):
                        return True, ""
            if not got:
                return False, self.msg_not_approved(first)

            data = self.load()
            if all(self.cwd_covered(d, data) or self.covered(d + "/x", data)
                   for d in need_dirs):
                return True, ""
            self._write_pending(need_dirs)
            self.update_store(lambda d: d["dialogs"].setdefault(session_id, []).append(self.now()))

            if files_here:
                prefill = first
            else:
                prefill = self.suggestion(need_dirs, session_cwd)
            error = ""
            for attempt in range(2):
                left = self.remaining()
                if attempt == 1 and left < SECOND_SHOWING_MIN_LEFT:
                    break
                give_up = int(max(5, min(DIALOG_MAX_GIVEUP, left - 5)))
                body = self._dialog_body(need_dirs, session_cwd, files_here, error)
                res = self.dialog(title="Claude Code: cloud folder access",
                                  body=body, prefill=self.display(prefill),
                                  give_up=give_up,
                                  allow_label=("Allow files here" if files_here else "Allow"))
                if not res or res.get("button") not in ("Allow", "Allow files here") \
                        or res.get("gaveUp"):
                    if res and res.get("button") == "Don't allow" and not res.get("gaveUp") \
                            and not res.get("error_timeout"):
                        self.update_store(lambda d: [d["cooldowns"].__setitem__(
                            self.canon(x), self.now() + COOLDOWN_SECONDS) for x in need_dirs])
                    return False, self.msg_not_approved(first) + " (The user did not approve it.)"
                ok, scope, path, error = self._validate_entry(
                    res.get("text", ""), need_dirs, files_here)
                if ok:
                    entry = {"path": self.canon(path), "scope": scope,
                             "display": self.display(path),
                             "approved_at": time.strftime("%Y-%m-%dT%H:%M:%S")}

                    def add(d):
                        d["approvals"] = [a for a in d["approvals"]
                                          if not (a["path"] == entry["path"]
                                                  and a["scope"] == entry["scope"])]
                        d["approvals"].append(entry)
                    self.update_store(add)
                    return True, ""
            return False, self.msg_not_approved(first) + " (The folder entered was not valid.)"
        finally:
            try:
                if os.path.exists(self.pending_path):
                    pend = self._read_pending()
                    if pend and pend.get("pid") == os.getpid():
                        os.unlink(self.pending_path)
            except Exception:
                pass
            try:
                fcntl.flock(lk, fcntl.LOCK_UN)
            except Exception:
                pass
            lk.close()

    def _dialog_body(self, need_dirs, session_cwd, files_here, error) -> str:
        lines = []
        if error:
            lines.append("⚠ " + error)
            lines.append("")
        if files_here:
            lines.append("Claude wants to write files directly in this top-level folder "
                         "(not its subfolders):")
        else:
            lines.append("Claude wants to write in:")
        for d in need_dirs[:3]:
            lines.append("  " + self.display(d))
        if any(SHORTCUT_CONTAINER in d or any(s in self.canon(d) for s in SHARED_CONTAINERS)
               for d in need_dirs):
            lines.append("(This folder is shared with others.)")
        lines.append("")
        lines.append("Requesting session: " + (self.display(session_cwd) if session_cwd else "?"))
        lines.append("")
        lines.append("Approve the folder below (you may shorten it to a parent folder). "
                     "It stays approved until you revoke it.")
        return "\n".join(lines)

    def _validate_entry(self, text: str, need_dirs, files_here: bool):
        raw = (text or "").strip()
        if not raw:
            return False, "", "", "No folder was entered."
        p = self.expand(raw, self.home, {})
        if p is None:
            return False, "", "", "That folder could not be understood."
        try:
            r = self.resolve_many([p])[p]
        except Exception:
            return False, "", "", "That folder could not be checked."
        real = r["real"]
        if self.area(real) != "cloud" or not r["isdir"]:
            return False, "", "", "That is not an existing cloud folder."
        c = self.canon(real)
        for d in need_dirs:
            cd = self.canon(d)
            if not (cd == c or cd.startswith(c + "/")):
                return False, "", "", "The folder must contain the place Claude writes to."
        if files_here:
            if len(need_dirs) != 1 or c != self.canon(need_dirs[0]):
                return False, "", "", "For a top-level folder only that folder itself can be approved."
            return True, "files-here", real, ""
        if self.non_approvable(real + "/x") or self.is_root(real):
            return False, "", "", "Top-level folders cannot be approved as a whole."
        return True, "recursive", real, ""

    def _read_pending(self):
        try:
            with open(self.pending_path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return None

    def _write_pending(self, need_dirs):
        try:
            tmp = self.pending_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"pid": os.getpid(),
                           "dirs": [self.canon(d) for d in need_dirs]}, fh)
            os.replace(tmp, self.pending_path)
        except Exception:
            pass

    # ------------------------------------------------------------ deciders

    def global_text_checks(self, text: str, is_shell: bool):
        low = text.casefold()
        # JSON \\uXXXX escapes decode to the key when Claude Code reads the file
        # (one or more backslashes: the tool input arrives JSON-dumped).
        decoded = re.sub(r"\\+u([0-9a-f]{4})", lambda m: chr(int(m.group(1), 16)), low)
        if "disableallhooks" in low or "disableallhooks" in decoded.casefold():
            return Decision("deny", "Blocked by drive-guard: changing disableAllHooks is not "
                                    "allowed from a Claude session.")
        if not is_shell:
            return None
        low = low.replace('"', "").replace("'", "")
        low = re.sub(r"/(?:\./)+", "/", re.sub(r"/{2,}", "/", low))
        home_forms = [re.escape(self.home.casefold()), r"~", r"\$home", r"\$\{home[^}]*\}",
                      re.escape("/users/" + self.user_name.casefold()),
                      re.escape("~" + self.user_name.casefold())]
        anchor = "(?:%s)" % "|".join(home_forms)
        claude_dir = re.search(anchor + r"/\.claude(?:/|$|(?=[\s;&|)]))", low)
        if (claude_dir and re.search(r"settings|setting\*|guardrails|drive-approvals", low)) \
                or "drive-approvals.json" in low or "/.claude/guardrails" in low:
            return Decision("deny", "Blocked by drive-guard: commands may not touch the user "
                                    "settings file or the guard's own files.")
        # CLAUDE_CONFIG_DIR is checked structurally in decide_shell (_config_dir_refusal),
        # so that a read-only search for the name is not refused.
        for seg in re.split(r"[;&|\n]", low):              # linear, token by token
            toks = seg.split()
            if any(t.startswith(("--bare", "--settings", "--setting-sources")) for t in toks) \
                    and "claude" in seg:
                return Decision("deny", "Blocked by drive-guard: starting Claude Code with "
                                        "--bare, --settings or --setting-sources is not allowed "
                                        "from a session.")
        if re.search(r"(?:^|[\s;&|(/])cliclick\b", low):
            return Decision("deny", "Blocked by drive-guard: scripting UI clicks or keystrokes "
                                    "is not allowed.")
        if "system events" in low and re.search(
                r"click|keystroke|key code|perform action|axpress|set value|select menu", low):
            return Decision("deny", "Blocked by drive-guard: scripting UI clicks or keystrokes "
                                    "is not allowed.")
        return None

    def decide_file_tool(self, ti: dict, cwd: str, mode: str, session_id: str):
        g = self.global_text_checks(_dumps(ti), is_shell=False)
        if g:
            return g
        raw = ti.get("file_path") or ti.get("notebook_path") or ""
        if not isinstance(raw, str) or not raw.replace("\x00", ""):
            return None
        p = self.expand(raw.replace("\x00", ""), cwd or self.home, {})
        r = self.resolve_many([p])[p]
        real = r["real"]
        gd = self.canon(self.guard_dir)
        if any(c == gd or c.startswith(gd + "/") for c in (self.canon(p), self.canon(real))):
            return Decision("deny", "Blocked by drive-guard: the guard's own files can't be "
                                    "changed from a Claude session.")
        us = self.canon(os.path.join(self.home, ".claude", "settings.json"))
        if us in (self.canon(p), self.canon(real)):
            if mode in ("bypassPermissions", "dontAsk"):
                return Decision("deny", "Blocked by drive-guard: the user settings file needs a "
                                        "prompt, which this mode does not show.")
            return Decision("ask", "drive-guard: this edits your user settings file.")
        area = self.area(real)
        if area == "other":
            return None
        if area == "library":
            return Decision("deny", "Blocked by drive-guard: writes under ~/Library are not "
                                    "allowed (only approved cloud folders are writable).")
        if self.is_stub(real):
            return Decision("deny", "Blocked by drive-guard: native Google Docs/Sheets stub "
                                    "files can't be edited; editing them breaks the document link.")
        if self.non_approvable(real) or (r["exists"] and r["nlink"] > 1 and not r["isdir"]):
            return Decision("deny", "Blocked by drive-guard: this cloud location can't be "
                                    "approved for writes.")
        data = self.load()
        parent = os.path.dirname(real)
        if not self.covered(real, data):
            files_here = self.is_root(parent) and self.files_here_root(parent)
            if self.is_root(parent) and not files_here:
                return Decision("deny", "Blocked by drive-guard: top-level cloud folders can't "
                                        "be approved for writes.")
            ok, why = self.request_approval([parent], files_here, cwd, session_id, mode)
            if not ok:
                return Decision("deny", why)
        if self.dot_component(real):
            if mode in ("bypassPermissions", "dontAsk"):
                return Decision("deny", "Blocked by drive-guard: writes inside dot-folders "
                                        "(.git, .claude, ...) in cloud storage need a prompt, "
                                        "which this mode does not show.")
            return Decision("ask", "drive-guard: this writes inside a dot-folder "
                                   "(.git, .claude, ...) in an approved cloud folder.")
        return Decision("allow", "drive-guard: approved cloud folder.")

    # ----- Bash ---------------------------------------------------------- #

    @staticmethod
    def segments_of(command: str):
        """Words of each simple command, operators removed (used by tests)."""
        toks, _bodies, _subs = lex(command)
        segs, cur = [], []
        for t in toks:
            if isinstance(t, Op) and t in SEGMENT_OPS:
                if cur:
                    segs.append(cur)
                cur = []
            elif not isinstance(t, Op):
                cur.append(t)
        if cur:
            segs.append(cur)
        return segs

    @staticmethod
    def _subst(w: str, vals: dict):
        """Substitute $NAME / ${NAME...} with every known value (iteratively, so no
        recursion limit). An unknown variable becomes NUL (cut there later)."""
        out, work, steps = [], [(w, 0)], 0
        while work and len(out) < 128:
            steps += 1
            if steps > 3000:
                out.append("\x00")
                break
            s, pos = work.pop()
            m = _VAR_RE.search(s, pos)
            if not m:
                out.append(s)
                continue
            head, tail = s[:m.start()], s[m.end():]
            name = m.group(1) or m.group(5)
            op, word = m.group(2), m.group(3) or ""
            known = vals.get(name)
            if op in (":-", "-", ":=", "="):
                opts = (list(known) if known else []) + [word]
            elif op in (":+", "+"):
                opts = [word] if known else [""]
            else:                          # plain, :? / ?, or a trim (value approximates it)
                opts = list(known) if known else None
            if opts is None:
                out.append(head + "\x00")
                continue
            for v in opts[:64]:
                work.append((head + v + tail, len(head)))
        return out

    def expand_shell(self, word: str, d: str, variables: dict, lexical: bool = False,
                     prev: str = None):
        """Candidate absolute paths for a shell word, as [(path, exact)].

        Brace lists, ~, ~<user>, ~+, ~-, $HOME, $PWD, $OLDPWD, $(pwd), ${NAME:-x}-style
        forms and tracked variables (several values each) are expanded. A glob keeps
        its static folder prefix plus GLOB_MARK ("something inside this folder",
        exact); a glob in a folder component adds a second level. An unknown value
        does the same with exact=False. Physical by default (bash and the kernel
        resolve '..' after symlinks); lexical for cd. [] = another user's home."""
        w = word.replace("\x00", "")
        w = re.sub(r"\$\(\s*pwd(?:\s+-[LP])?\s*\)|`\s*pwd(?:\s+-[LP])?\s*`", lambda _m: d, w)
        w = re.sub(r"\$\(\s*mktemp\b[^)]*\)|`\s*mktemp\b[^`]*`",
                   lambda _m: "/tmp/" + GLOB_MARK, w)
        vals = dict(variables)
        vals["HOME"] = [self.home]
        vals["PWD"] = [d]
        if prev:
            vals["OLDPWD"] = [prev]
        out = []
        for b in _braces(w):
            if b.startswith("~"):
                m = re.match(r"~([^/]*)(.*)$", b, re.S)
                user, rest = m.group(1), m.group(2)
                if user == "" or user.casefold() == self.user_name.casefold():
                    b = self.home + rest
                elif user == "+":
                    b = d + rest
                elif user == "-":
                    b = (prev + rest) if prev else "\x00" + rest
                else:
                    continue
            for s in self._subst(b, vals):
                cuts = [i for i in (s.find(ch) for ch in "\x00$`*?[{") if i >= 0]
                exact = True
                if cuts:
                    cut = min(cuts)
                    exact = s[cut] in "*?[{"
                    pre = s[:cut]
                    deeper = "/" in s[cut:]
                    s = (pre[:pre.rfind("/") + 1] or "./") + GLOB_MARK + \
                        ("/" + GLOB_MARK if deeper else "")
                s = re.sub(r"^/{2,}", "/", s)
                if not s.startswith("/"):
                    s = os.path.join(d, s)
                out.append((os.path.normpath(s) if lexical else s, exact))
        return out[:64]

    def _values(self, vals, cands, variables):
        """Values of an assignment or a for-list, path-like ones made absolute.
        None if a value can't be known (the variable becomes unknown)."""
        out = []
        for v in vals:
            if _pathlike(v):
                ps = self.expand_shell(v, cands[-1], variables, lexical=True)
                if not ps:
                    continue
                if not all(e for _p, e in ps):
                    return None
                out.extend(p for p, _e in ps)
            else:
                out.append(v)
        return out[:64]

    def _assign(self, a, cands, variables, st):
        k, v = a.split("=", 1)
        append = k.endswith("+")
        k = k.rstrip("+")
        if append:
            olds = variables.get(k)
            vv = None if olds is None else self._values([o + v for o in olds], cands, variables)
        else:
            vv = self._values([v], cands, variables)
        if vv is None:
            variables.pop(k, None)
            st.blobs.append((v, "word"))         # e.g. OUT=$(echo ~/Library/...)
        else:
            variables[k] = vv or [""]
        if k == "CDPATH":
            st.unknown_cwd = True

    @staticmethod
    def _through_links(p, links):
        for lp, tgt in links.items():
            if p == lp or p.startswith(lp + "/"):
                return tgt + p[len(lp):]
        return p

    def _embedded_refs(self, text: str):
        """Home-anchored paths written inside text the parser didn't account for
        (code strings, heredoc bodies, options and values it can't read)."""
        rx = getattr(self, "_ref_re", None)
        if rx is None:
            anchors = [r"~(?:%s)?" % re.escape(self.user_name), r"\$\{?HOME(?:[:%#][^}/]*)?\}?",
                       r"(?:/System/Volumes/Data)?/+" + re.escape(self.home.lstrip("/"))]
            rx = re.compile(r"(?:%s)(/[^\"'`,;()<>|&\n\r\[\]{}*?$\\]*)" % "|".join(anchors),
                            re.I)
            self._ref_re = rx
        out = []
        for m in rx.finditer(text):
            tail = re.sub(r"/{2,}", "/", m.group(1)).rstrip(" \t")
            out.append(self.home + tail)
        return out

    @staticmethod
    def _strip_wrappers(words):
        """Drop time/nice/env/timeout/flock/xargs/... and their options. Returns
        (words, ran_under_xargs, env -S strings, env -C folders)."""
        xargs, extra, chdirs = False, [], []
        while words:
            w = os.path.basename(words[0])
            if w not in WRAPPER_ARGS:
                break
            words = words[1:]
            if w == "command" and words and words[0] in ("-v", "-V"):
                return [], xargs, extra, chdirs
            if w == "xargs":
                xargs = True
            argset = WRAPPER_ARGS[w]
            while words and words[0].startswith("-") and words[0] != "-":
                o = words.pop(0)
                if o == "--":
                    break
                if w == "env" and o.startswith("--chdir="):
                    chdirs.append(o.split("=", 1)[1])
                    continue
                if w == "env" and o in ("-C", "--chdir") and words:
                    chdirs.append(words.pop(0))
                    continue
                if w == "env" and o in ("-S", "--split-string") and words:
                    extra.append(words.pop(0))
                    continue
                if "=" not in o and words and (o in argset or (
                        len(o) > 2 and not o.startswith("--") and ("-" + o[-1]) in argset)):
                    words.pop(0)
            if w == "env":
                while words and _ASSIGN_RE.match(words[0]):
                    words.pop(0)
            if w in ("timeout", "flock") and words:
                words.pop(0)                    # the duration / the lock file
        return words, xargs, extra, chdirs

    @staticmethod
    def _find_roots(plain):
        """find [-H|-L|-P] [-EXdsx] [-f path] path... expression -> (roots, expression)."""
        k, roots = 0, []
        while k < len(plain) and re.fullmatch(r"-[HLPEXdsx]+|-O\d", plain[k]):
            k += 1
        while k + 1 < len(plain) and plain[k] == "-f":
            roots.append(plain[k + 1])
            k += 2
        while k < len(plain) and not plain[k].startswith("-") and plain[k] not in ("(", "!", ")"):
            roots.append(plain[k])
            k += 1
        return roots or ["."], plain[k:]

    def _add(self, st, ws, dirs, variables, explained, as_dir=False, mention=False,
             pathlike_only=False, into=None, child=False, nofollow=False, nodot=False,
             kind="unknown"):
        for w in ws:
            if not w or "://" in w:
                continue
            if pathlike_only and not _pathlike(w):
                continue
            exact_all = True
            for d in dirs:
                for p, exact in self.expand_shell(w, d, variables):
                    exact_all = exact_all and exact
                    if child:
                        p = os.path.join(p, GLOB_MARK)
                    p = self._through_links(p, st.links)
                    if mention:
                        st.mentions.append((p, kind))
                    else:
                        st.writes.append((p, as_dir, into, exact, nofollow, nodot))
            # only a word that reads as a plain path counts as accounted for;
            # program text (quotes, braces, redirections) still goes to the text check
            if exact_all and not re.search(r"[\"'(){}<>;|\n]", w):
                explained.add(w)

    def _scan(self, text, st, cands, variables, depth):
        if depth > 4:
            st.blobs.append((text, "code"))
            st.cfg_total += _cfg_count(text)
            return
        tokens, bodies, subs = lex(text)
        st.stdin_texts.extend(bodies)
        for s in subs:
            self._scan(s, st, list(cands), dict(variables), depth + 1)
        segs, cur = [], []
        for t in tokens:
            if isinstance(t, Op) and t in SEGMENT_OPS:
                if cur:
                    segs.append(cur)
                cur = []
            else:
                cur.append(t)
        if cur:
            segs.append(cur)
        hd = [0]
        for seg in segs:
            self._segment(seg, st, cands, variables, bodies, hd, depth)

    def _segment(self, seg, st, cands, variables, bodies, hd, depth):
        # 1. redirects, anywhere in the segment (bash allows "> f cmd")
        words, redir_w, texts = [], [], []
        j = 0
        while j < len(seg):
            a = seg[j]
            if isinstance(a, Op):
                nxt = seg[j + 1] if j + 1 < len(seg) and not isinstance(seg[j + 1], Op) else None
                if a in REDIRECT_WRITE_OPS:
                    if nxt is not None and not re.fullmatch(r"\d+-?|-", nxt):
                        redir_w.append(nxt)
                elif a in HEREDOC_OPS:
                    if hd[0] < len(bodies):
                        texts.append(bodies[hd[0]])
                    hd[0] += 1
                elif a == "<<<" and nxt is not None:
                    texts.append(nxt)
                    st.stdin_texts.append(nxt)
                j += 2 if nxt is not None else 1
                continue
            words.append(a)
            j += 1
        st.allwords.extend(words + redir_w)
        st.cfg_total += sum(_cfg_count(w) for w in words + redir_w) + \
            sum(_cfg_count(t) for t in texts)

        def feed(cmd_name):
            if cmd_name not in DATA_SINKS:
                st.blobs.extend((_strip_subs(t), "code") for t in texts)

        def redirect_only():
            if redir_w:
                st.nonro.append(list(cands))
                self._add(st, redir_w, list(cands), variables, set())

        # 2. reserved words, function definitions, loops, tests
        while words and words[0] in RESERVED:
            words.pop(0)
        if words and words[0] == "function":
            words = words[2:]
            while words and words[0] in RESERVED:
                words.pop(0)
        if words and words[0] in ("case", "[["):
            redirect_only()
            return
        if words and words[0] in ("for", "select") and len(words) >= 2:
            vals = words[3:] if len(words) > 2 and words[2] == "in" else []
            v = self._values(vals, cands, variables)
            if v is None:
                variables.pop(words[1], None)
            else:
                variables[words[1]] = v or [""]
            return
        # 3. assignments
        assigns = []
        while words and _ASSIGN_RE.match(words[0]):
            assigns.append(words.pop(0))
        if words and words[0] in ("export", "declare", "local", "readonly", "typeset"):
            assigns.extend(a for a in words[1:] if _ASSIGN_RE.match(a))
            words = []
        if words and words[0] in ("read", "mapfile", "readarray"):
            for a in words[1:]:
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", a):
                    variables.pop(a, None)
            feed("read")
            redirect_only()
            return
        if not words:
            for a in assigns:
                self._assign(a, cands, variables, st)
            feed("")
            redirect_only()
            return
        if any(a.startswith("CDPATH=") for a in assigns):
            st.unknown_cwd = True
        # 4. wrappers
        words, under_xargs, extra, chdirs = self._strip_wrappers(words)
        for code in extra:
            self._scan(code, st, list(cands), dict(variables), depth + 1)
        if not words:
            feed("")
            redirect_only()
            return
        name = os.path.basename(words[0])
        plain = words[1:]
        feed(name)
        cmd_readonly = name not in ("cd", "pushd", "chdir", "popd") and \
            self._is_readonly(name, plain)
        first_operand = next((a for a in plain if a == "-" or not a.startswith("-")), None)
        if name in ("eval", "source", ".") or (under_xargs and not cmd_readonly) or (
                _INTERPRETER_RE.fullmatch(name) and first_operand in (None, "-")
                and not any(a in CODE_FLAGS for a in plain)):
            st.exec_input = True        # runs text from stdin or from other commands
        if cmd_readonly and not (name == "printf" and any(a.startswith("-v") for a in plain)):
            # arguments of a read-only command can't change the environment
            # (printf -v assigns a variable, so it is not counted here)
            st.cfg_inert += sum(_cfg_count(w, inert=True) for w in plain)
        if name == "echo":
            st.stdin_texts.append(" ".join(a for a in plain if not re.fullmatch(r"-[neE]+", a)))
        elif name == "printf":                          # in case it is piped into a shell
            st.stdin_texts.extend(plain)

        # 5. folder changes
        if name in ("cd", "pushd", "chdir"):
            dest = next((a for a in plain if a == "-" or not a.startswith("-")), "~")
            if dest == "-":
                if len(cands) >= 2:
                    cands.append(cands[-2])
                else:
                    st.unknown_cwd = True
            else:
                ps = self.expand_shell(dest, cands[-1], variables, lexical="-P" not in plain,
                                       prev=cands[-2] if len(cands) > 1 else None)
                if ps and all(e and GLOB_MARK not in p for p, e in ps):
                    cands.extend(p for p, _e in ps)
                else:
                    st.unknown_cwd = True
            return
        if name == "popd":
            st.unknown_cwd = True
            return

        seg_dirs = list(cands)
        explained = set()
        ops, optvals = parse_args(name, plain)
        code_words = {plain[k + 1] for k in range(len(plain) - 1) if plain[k] in CODE_FLAGS} \
            if name not in SHELLS and name not in PROGRAMS and name not in ("find", "bfs") \
            else set()

        def dirs_from(word):
            ps = self.expand_shell(word, cands[-1], variables, lexical=True)
            if ps and all(e for _p, e in ps):
                seg_dirs.extend(p for p, _e in ps)
                explained.add(word)
            else:
                st.unknown_cwd = True

        for w in chdirs:
            dirs_from(w)
        for a in assigns:                       # VAR=value cmd: the value applies to cmd
            k, v = a.split("=", 1)
            if k.rstrip("+") in ("GIT_WORK_TREE", "GIT_DIR"):
                dirs_from(v)
            else:
                st.blobs.append((_strip_subs(v), "word"))
        if name == "git":
            k = 0
            while k < len(plain):
                a = plain[k]
                if a in ("-C", "--work-tree", "--git-dir") and k + 1 < len(plain):
                    dirs_from(plain[k + 1])
                    k += 2
                    continue
                if a.startswith(("--work-tree=", "--git-dir=")):
                    dirs_from(a.split("=", 1)[1])
                    k += 1
                    continue
                if a in ("-c", "--namespace", "--config-env", "--exec-path") and k + 1 < len(plain):
                    k += 2
                    continue
                if a.startswith("-"):
                    k += 1
                    continue
                break
        for o, v in optvals:
            if v and _opt_in(o, DIR_OPTS.get(name, ())):
                dirs_from(v)

        readonly = (not st.complex) and not redir_w and not assigns and \
            self._is_readonly(name, plain)
        if name in ("find", "bfs"):
            roots, expr = self._find_roots(plain)
            filtered = any(a in FIND_FILTERS for a in expr)
            for r in roots:                     # for xargs: what find prints
                for dd in seg_dirs:
                    st.pathlike.extend((p, filtered or r.rstrip("/") in (".", ""))
                                       for p, _e in self.expand_shell(r, dd, variables))
        else:
            for a in ops:                       # for xargs, every path-like operand
                if _pathlike(a):
                    for dd in seg_dirs:
                        st.pathlike.extend((p, False) for p, _e in self.expand_shell(a, dd, variables))
        if not readonly:
            st.nonro.append(seg_dirs)

        def add(ws, **kw):
            self._add(st, ws, seg_dirs, variables, explained, **kw)

        add(redir_w)
        if name in ("echo", "printf"):
            explained.update(plain)             # data, not paths (pipes into a shell: see above)
        if readonly:
            return

        # 6. operand roles
        tree = name in TREE_FLAG_COMMANDS and any(o in TREE_OPTS for o, _v in optvals)

        def optval(*names):
            for o, v in optvals:
                if v is not None and o in names:
                    return v
            return None

        if under_xargs and (name in ALL_OPERANDS_WRITE or name in DEST_LAST or
                            name in ("mv", "sed", "gsed", "perl")):
            st.xargs = True
            st.xargs_tree = st.xargs_tree or tree or name == "mv"
        if name not in TAR:
            for o, v in optvals:                # option values that are written
                if v and _opt_in(o, WRITE_OPTS.get(name, ())):
                    add([v])
                    explained.add(o + "=" + v)
        if name == "install" and any(o == "-d" for o, _v in optvals):
            add(ops, as_dir=True)
        elif name in ALL_OPERANDS_WRITE:
            add(ops, as_dir=tree or name in ("rmdir", "mkdir"),
                nofollow=name in ("rm", "unlink"))
            add([v for _o, v in optvals if v], mention=True, pathlike_only=True, kind="read")
        elif name == "mv" or name in DEST_LAST:
            tdir = optval("-t", "--target-directory")
            if tdir is not None:
                srcs, dest = ops, tdir
            elif len(ops) >= 2:
                srcs, dest = ops[:-1], ops[-1]
            else:
                srcs, dest = ops, None
            src_paths = [p for s in srcs for dd in seg_dirs
                         for p, _e in self.expand_shell(s, dd, variables)]
            names = [GLOB_MARK] if name == "rsync" else [_basename(s) for s in srcs]
            if name == "mv":
                add(srcs, nofollow=True)
            elif name == "rsync" and "--remove-source-files" in plain:
                add(srcs)
            else:
                add(srcs, mention=True, pathlike_only=True, kind="read")
            if dest is not None:
                add([dest], as_dir=tree or name == "ln", into=(names, src_paths),
                    nofollow=name == "ln")
            if name == "ln" and srcs:
                link_word = dest if dest is not None else _basename(srcs[0])
                if dest is None:                # ln -s TARGET: link named like it, here
                    add([link_word], as_dir=True, nofollow=True)
                for dd in seg_dirs:
                    for lp, e in self.expand_shell(link_word, dd, variables, lexical=True):
                        if e and GLOB_MARK not in lp:
                            tg = self.expand_shell(srcs[0], os.path.dirname(lp), variables)
                            if tg:
                                st.links[lp] = tg[0][0]
        elif name in PROGRAMS:
            prog = optval("-e", "-E", "--expression") if name not in ("awk", "gawk", "nawk",
                                                                      "mawk") else None
            files = [o for o in ops if o != ""]
            if prog is None and files and not any(o in ("-f", "--file") for o, _v in optvals):
                prog, files = files[0], files[1:]
            if prog is not None:
                explained.add(prog)
                if _program_writes(name, prog):
                    st.blobs.append((_strip_subs(prog), "writer"))
                    add(_program_outputs(name, prog))
            if any(o.startswith("-i") or o == "--in-place" for o, _v in optvals):
                add(files)
            else:
                add(files, mention=True, pathlike_only=True, kind="read")
        elif name in ("find", "bfs"):
            m = 0
            while m < len(expr):
                a = expr[m]
                if a in ("-exec", "-execdir", "-ok", "-okdir"):
                    inner, m = [], m + 1
                    while m < len(expr) and expr[m] not in (";", "+"):
                        inner.append(expr[m])
                        m += 1
                    if inner:                   # runs once per match: {} = inside a root
                        for r in roots:
                            sub = [w.replace("{}", r.rstrip("/") + "/" + GLOB_MARK) for w in inner]
                            sc = list(cands) if a in ("-exec", "-ok") else \
                                [p for dd in seg_dirs for p, _e in self.expand_shell(
                                    r.rstrip("/") + "/" + GLOB_MARK, dd, variables)]
                            self._segment(sub, st, sc or list(cands), dict(variables), [],
                                          [0], depth + 1)
                elif a in ("-fprint", "-fprint0", "-fls", "-fprintf") and m + 1 < len(expr):
                    add([expr[m + 1]])
                m += 1
            if "-delete" in expr:
                add(roots, as_dir=True, child=True)
                if not filtered:
                    add([r for r in roots if r.rstrip("/") not in (".", "")], as_dir=True)
            else:
                add(roots, mention=True, pathlike_only=True, kind="read")
            explained.update(plain)
        elif name == "git":
            sub, rest = git_subcommand(plain)
            gops, govs = parse_args("git", rest)
            for o, v in govs:
                if v is None:
                    continue
                if _opt_in(o, ("--output", "--output-directory")) or \
                        (o == "-o" and sub in ("archive", "format-patch")):
                    add([v], as_dir=sub == "format-patch")
                explained.add(v)                # messages, refs, formats: not paths
                explained.add(o + "=" + v)
            if sub == "clone":
                if len(gops) >= 2:
                    add([gops[-1]], as_dir=True)
            elif sub == "worktree" and gops[:1] == ["add"]:
                if len(gops) >= 2:
                    add([gops[1]], as_dir=True)
            elif sub == "config":
                add([".git/config"])            # writes the repository's own config
            else:
                add([g for g in gops if g in (".", "./", ":/")], child=True, nodot=True)
                add([g for g in gops if g not in (".", "./", ":/")], pathlike_only=True,
                    nodot=True)
        elif name == "dd":
            for a in ops:
                if a.startswith("of="):
                    add([a[3:]])
                    if a[3:] in explained:
                        explained.add(a)
                elif "=" in a:
                    add([a.split("=", 1)[1]], mention=True, pathlike_only=True, kind="read")
        elif name in TAR:
            letters = ops[0] if ops and re.fullmatch(r"[A-Za-z]+", ops[0]) and not any(
                o in ("-f", "--file") for o, _v in optvals) else ""
            rest = list(ops[1:]) if letters else list(ops)
            create = any(o in ("-c", "-r", "-u", "--create", "--append", "--update")
                         for o, _v in optvals) or any(c in "cru" for c in letters)
            extract = any(o in ("-x", "--extract", "--get") for o, _v in optvals) or "x" in letters
            archives = [v for o, v in optvals if v and o in ("-f", "--file")]
            cdirs = [v for o, v in optvals if v and o in ("-C", "--directory")]
            for c in letters:
                if c == "f" and rest:
                    archives.append(rest.pop(0))
                elif c == "C" and rest:
                    cdirs.append(rest.pop(0))
            archives = [a for a in archives if a != "-"]
            if create or not extract:
                if create or not any(o in ("-t", "--list") for o, _v in optvals) and "t" not in letters:
                    add(archives)
                else:
                    add(archives, mention=True, kind="read")
            else:
                add(archives, mention=True, kind="read")
            if extract:
                add(cdirs, child=True)          # files land inside -C
            else:
                add(cdirs, mention=True, kind="read")
            add(rest, mention=True, pathlike_only=True, kind="read")
            explained.update(archives + cdirs)
        elif name == "zip":
            if ops:
                add(ops[:1])
                add(ops[1:], mention=True, pathlike_only=True, kind="read")
        elif name in SHELLS:
            code = optval("-c")
            sops = list(ops)
            if code == "--":
                code = sops.pop(0) if sops else None
            if code is not None:
                explained.add(code)
                self._scan(code, st, list(seg_dirs), dict(variables), depth + 1)
            elif any(o == "-s" for o, _v in optvals) or not sops or \
                    sops[0] in ("-", "/dev/stdin", "/dev/fd/0"):
                st.stdin_shell = True
            else:
                add(sops[:1], mention=True, kind="read")
        elif name in ("source", "."):
            if not ops or ops[0] in ("-", "/dev/stdin", "/dev/fd/0"):
                st.stdin_shell = True
            else:
                add(ops[:1], mention=True, kind="read")
        elif name == "eval":
            explained.update(plain)
            self._scan(" ".join(plain), st, list(seg_dirs), dict(variables), depth + 1)
        else:
            for o, v in optvals:
                if v and not _opt_in(o, WRITE_OPTS.get(name, ())):
                    add([v], mention=True, pathlike_only=True)
                    if v in explained:
                        explained.add(o + "=" + v)
            for a in ops:
                if a in code_words:                 # python -c CODE, Rscript -e CODE
                    continue
                if _ASSIGN_RE.match(a):             # make DESTDIR=..., key=path
                    v = a.split("=", 1)[1]
                    add([v], mention=True, pathlike_only=True)
                    if v in explained:
                        explained.add(a)
                else:
                    add([a], mention=True, pathlike_only=True)

        # 7. code strings, and words nothing above accounted for, go to the text check
        for idx, w in enumerate(words):
            is_code = idx > 1 and words[idx - 1] in CODE_FLAGS and w in code_words
            if not is_code and (w in explained or ("=" in w and w.split("=", 1)[1] in explained)):
                continue
            st.blobs.append((_strip_subs(w), "code" if is_code else "word"))

    @staticmethod
    def _config_dir_refusal(st):
        """Refuse anything that could set, export, unset or otherwise use
        CLAUDE_CONFIG_DIR. A mention is allowed only as a plain argument of a
        read-only command (searching for the name, printing it), and only when
        nothing in the command executes text the guard can't see (a shell
        reading stdin, xargs, eval, source). Every other check still applies."""
        if not st.cfg_total:
            return None
        if st.cfg_total > st.cfg_inert or st.stdin_shell or st.exec_input:
            return Decision("deny", "Blocked by drive-guard: changing or using Claude Code's "
                                    "config folder (CLAUDE_CONFIG_DIR) is not allowed from a "
                                    "session. A read-only search for the name is fine.")
        return None

    def decide_shell(self, command: str, cwd: str, mode: str, session_id: str):
        command = command.replace("\x00", "")
        g = self.global_text_checks(command, is_shell=True)
        if g:
            return g
        cwd = cwd or self.home
        mentions_cloud = any(w in command.casefold() for w in PROVIDER_WORDS)
        st = _Scan()
        st.complex = any(x in command for x in ("$(", "`", "<(", ">(", "=(")) or \
            re.search(r"(?:^|[\s;&|(])eval\b", command) is not None
        self._scan(command, st, [cwd], {}, 0)
        if st.stdin_shell:                       # cat <<EOF | bash, echo … | sh, bash <<< '…'
            for t in list(st.stdin_texts):
                self._scan(t, st, [cwd], {}, 1)
        g = self.global_text_checks(" ".join(st.allwords), is_shell=True)
        if g:
            return g
        g = self._config_dir_refusal(st)
        if g:
            return g
        if st.xargs:
            for p, contents_only in st.pathlike:
                if contents_only:
                    st.writes.append((os.path.join(p, GLOB_MARK), st.xargs_tree, None, True,
                                      False, False))
                else:
                    st.writes.append((p, st.xargs_tree, None, True, False, False))

        refs, code_unanchored = [], False            # refs: (path, blob kind)
        if st.nonro:
            for text, kind in st.blobs:
                found = self._embedded_refs(text)
                refs.extend((p, kind) for p in found)
                if kind != "word" and not found and \
                        any(w in text.casefold() for w in PROVIDER_WORDS):
                    code_unanchored = True
        inexact_write = any(not w[3] for w in st.writes)

        all_paths = [p for p, _k in refs]
        for p, _a, into, _e, nofollow, _n in st.writes:
            all_paths.append(p)
            if nofollow:
                all_paths.append(os.path.dirname(p))
            if into:
                all_paths.extend(into[1])
        all_paths.extend(p for p, _k in st.mentions)
        for s in st.nonro:
            all_paths.extend(s)
        try:
            res = self.resolve_many(all_paths)
        except ResolveTimeout:
            if mentions_cloud or any(self.area(p) != "other" for p in all_paths):
                return Decision("deny", "Blocked by drive-guard: a cloud path could not be "
                                        "checked in time (is Drive offline?). Try again later.")
            return None

        data = self.load()
        deny = None
        asks = {}                                # dot | write | unknown | read -> reason
        need = {}                                # canon -> (real dir, files_here)

        def deny_with(msg):
            nonlocal deny
            deny = deny or Decision("deny", "Blocked by drive-guard: " + msg)

        def need_dir(real_dir, files_here=False):
            if GLOB_MARK in real_dir:
                deny_with("a wildcard here spans several cloud folders; name the folder.")
            else:
                need[self.canon(real_dir)] = (real_dir, files_here)

        # effective-folder rule
        session_in_cloud = False
        for s in st.nonro:
            for d in s:
                rd = res[d]["real"]
                a = self.area(rd)
                if a == "library":
                    deny_with("commands that run inside ~/Library are not allowed.")
                elif a == "cloud":
                    session_in_cloud = True
                    if not self.cwd_covered(rd, data):
                        if self.non_approvable(rd + "/x") or self.is_root(rd):
                            deny_with("commands can't run in a top-level cloud folder; start "
                                      "the session in a subfolder.")
                        else:
                            need_dir(rd)
                    if self.dot_component(rd):
                        asks.setdefault("dot", "drive-guard: this command runs inside a "
                                               "dot-folder (.git, .claude, ...) in cloud storage.")
        if st.unknown_cwd and st.nonro and (mentions_cloud or session_in_cloud):
            asks.setdefault("write", "drive-guard: this command changes folder in a way that "
                                     "can't be checked, near cloud storage.")

        # explicit write targets
        for p, as_dir, into, exact, nofollow, nodot in st.writes:
            r = res[p]
            if nofollow and os.path.basename(p) in (".", "..", ""):
                nofollow = False
            if nofollow:                         # rm/unlink/mv/ln act on a link itself
                pr = res[os.path.dirname(p)]
                real0 = os.path.join(pr["real"], os.path.basename(p))
                same = r["real"] == real0
                targets = [(real0, as_dir or (same and r["isdir"]), r if same else None)]
            elif into is not None and r["isdir"]:
                idir = as_dir or any(res[s]["isdir"] for s in into[1] if s in res)
                targets = [(os.path.join(r["real"], nm), idir, None) for nm in into[0]]
            else:
                targets = [(r["real"], as_dir or r["isdir"], r)]
            if not exact and (mentions_cloud or session_in_cloud or
                              any(self.area(t[0]) != "other" for t in targets)):
                asks.setdefault("write", "drive-guard: this writes to a path built from a value "
                                         "the guard can't know (a variable or $(...)).")
            for real, dir_op, info in targets:
                a = self.area(real)
                if a == "other":
                    continue
                if a == "library":
                    deny_with("writes under ~/Library are not allowed.")
                    continue
                if self.is_stub(real) or self.non_approvable(real) or (
                        info and info["exists"] and info["nlink"] > 1 and not info["isdir"]):
                    deny_with("this cloud location can't be approved for writes.")
                    continue
                if self.is_root(real):
                    deny_with("top-level cloud folders can't be changed as a whole.")
                    continue
                if not self.covered(real, data, as_dir_op=dir_op):
                    parent = os.path.dirname(real)
                    if self.is_root(parent):
                        if not dir_op and self.files_here_root(parent):
                            need_dir(parent, files_here=True)
                        else:
                            deny_with("top-level cloud folders can't be approved as a whole.")
                    else:
                        need_dir(parent)
                if self.dot_component(real) and not nodot:
                    asks.setdefault("dot", "drive-guard: this writes inside a dot-folder "
                                           "(.git, .claude, ...) in a cloud folder.")

        # operands of unknown role, and read sources
        for p, kind in st.mentions:
            r = res[p]
            real = r["real"]
            if self.area(real) != "cloud":
                continue
            if not session_in_cloud:
                if kind == "read":
                    asks.setdefault("read", "drive-guard: this command reads a cloud file. "
                                            "Approving runs it once; it grants no folder access.")
                else:
                    asks.setdefault("unknown", "drive-guard: this command uses a cloud path "
                                               "(it may read or write it). Approving runs it "
                                               "once; it grants no folder access.")
                continue
            if self.covered(real, data) or (r["isdir"] and self.cwd_covered(real, data)):
                if self.dot_component(real) and kind != "read":
                    asks.setdefault("dot", "drive-guard: this command names a dot-folder "
                                           "(.git, .claude, ...) in a cloud folder.")
                continue
            if kind == "read":
                asks.setdefault("read", "drive-guard: this command reads a cloud file outside "
                                        "the approved folders.")
                continue
            parent = os.path.dirname(real)
            if self.is_root(real) or self.is_root(parent) or self.non_approvable(real):
                asks.setdefault("write", "drive-guard: this command names a top-level cloud "
                                         "location outside the approved folders.")
            else:
                need_dir(parent)

        if deny:
            return deny
        if need:
            items = list(need.values())
            outer = [x for x in items if not any(
                y is not x and not y[1] and self.canon(x[0]).startswith(self.canon(y[0]) + "/")
                for y in items)]
            if len(outer) > 1:
                return Decision("deny", "Blocked by drive-guard: this command writes to several "
                                        "cloud folders; split it into one command per folder.")
            d, files_here = outer[0]
            ok, why = self.request_approval([d], files_here, cwd, session_id, mode)
            if not ok:
                return Decision("deny", why)
            data = self.load()

        # paths written inside code, bodies and values the parser couldn't read
        for p, kind in refs:
            r = res[p]
            folder = r["anc"] if r["anc_isdir"] else os.path.dirname(r["anc"])
            a = self.area(folder)
            if a == "library":
                if kind == "writer" or inexact_write:
                    return Decision("deny", "Blocked by drive-guard: this command writes to a "
                                            "path the guard can't work out and names ~/Library.")
                asks.setdefault("write", "drive-guard: this command names a path in ~/Library "
                                         "in a form the guard can't check.")
            elif a == "cloud" and not self.cwd_covered(folder, data):
                asks.setdefault("write", "drive-guard: this command names a cloud path outside "
                                         "the approved folders, in a form the guard can't check.")
        if code_unanchored:
            asks.setdefault("write", "drive-guard: this script mentions cloud storage in a form "
                                     "the guard can't check.")

        if asks:
            reason = asks.get("dot") or asks.get("write") or asks.get("unknown") or asks.get("read")
            if mode in ("bypassPermissions", "dontAsk") and \
                    any(k in asks for k in ("dot", "write", "unknown")):
                return Decision("deny", "Blocked by drive-guard: " + reason.split(": ", 1)[-1]
                                + " This mode shows no prompt, so it is refused.")
            return Decision("ask", reason)
        return None

    @staticmethod
    def _is_readonly(name: str, plain) -> bool:
        if name == "git":
            sub, rest = git_subcommand(plain)
            head = plain[:len(plain) - len(rest)]
            if any(a == "-c" or a.startswith(("--config-env", "--exec-path")) for a in head):
                return False
            if sub not in GIT_READONLY:
                if sub == "branch":
                    return all(a in ("-a", "-r", "--all", "--remotes", "--list", "-v",
                                     "-vv", "--show-current") for a in rest)
                if sub == "remote":
                    return rest in ([], ["-v"])
                return False
            if sub == "config":
                return any(a in ("--get", "--list", "-l", "--get-all") for a in rest)
            return not any(_opt_matches(a.split("=", 1)[0], f)
                           for a in rest for f in GIT_READONLY_FORBIDDEN)
        if name not in READONLY:
            return False
        forbidden = READONLY[name]
        if forbidden is None:
            return False
        if name in ("find", "bfs"):
            return not any(a == f or a.startswith(f) for a in plain for f in forbidden)
        _ops, optvals = parse_args(name, plain)
        return not any(_opt_matches(o, f) for o, _v in optvals for f in forbidden)

    # ------------------------------------------------------------- entry

    def decide(self, event: dict):
        tool = event.get("tool_name", "")
        ti = event.get("tool_input") or {}
        if not isinstance(ti, dict):
            return None                            # Claude Code validates the schema
        cwd = event.get("cwd") or self.home
        mode = event.get("permission_mode") or "default"
        sid = str(event.get("session_id") or "?")
        if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
            return self.decide_file_tool(ti, cwd, mode, sid)
        if tool == "Bash" or tool.endswith("run_in_terminal"):
            tcwd = ti.get("cwd") if isinstance(ti, dict) else None
            if isinstance(tcwd, str) and tcwd:       # the Terminal-panel tool's own folder
                cwd = self.expand(tcwd, cwd)
            return self.decide_shell(str(ti.get("command") or ""), cwd, mode, sid)
        return None


# --------------------------------------------------------------------------- #
# macOS helpers
# --------------------------------------------------------------------------- #

_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}


def escape_for_display(s: str) -> str:
    out = []
    for ch in s:
        o = ord(ch)
        if o < 0x20 or o == 0x7F or o in _BIDI:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    return "".join(out)


_JXA = r"""
function run(argv) {
  var app = Application.currentApplication();
  app.includeStandardAdditions = true;
  var title = argv[0], body = argv[1], prefill = argv[2];
  var giveUp = parseInt(argv[3], 10), allowLabel = argv[4];
  try { app.activate(); } catch (e) {}
  try { app.beep(1); } catch (e) {}
  try {
    var r = app.displayDialog(body, {
      withTitle: title, defaultAnswer: prefill,
      buttons: ["Don't allow", allowLabel],
      defaultButton: "Don't allow", cancelButton: "Don't allow",
      givingUpAfter: giveUp, withIcon: "caution"
    });
    return JSON.stringify({button: r.buttonReturned, text: r.textReturned, gaveUp: !!r.gaveUp});
  } catch (e) {
    return JSON.stringify({button: "Don't allow", text: "", gaveUp: false,
                           error: String(e.errorNumber || e)});
  }
}
"""

_CHILD = {"proc": None}


def _on_term(signum, frame):
    p = _CHILD.get("proc")
    if p is not None:
        try:
            p.kill()
        except Exception:
            pass
    os._exit(1)


def show_dialog(title: str, body: str, prefill: str, give_up: int, allow_label: str):
    proc = subprocess.Popen(
        [OSASCRIPT, "-l", "JavaScript", "-e", _JXA, "--",
         title, body, prefill, str(int(give_up)), allow_label],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env={})
    _CHILD["proc"] = proc
    try:
        out, _err = proc.communicate(timeout=give_up + 10)
    except subprocess.TimeoutExpired:
        proc.kill()
        return {"button": "Don't allow", "gaveUp": True, "error_timeout": True}
    finally:
        _CHILD["proc"] = None
    try:
        res = json.loads(out.strip().splitlines()[-1])
    except Exception:
        return {"button": "Don't allow", "gaveUp": False, "error_timeout": True}
    if not isinstance(res, dict):
        return {"button": "Don't allow", "gaveUp": False, "error_timeout": True}
    return res


def mac_idle_or_locked() -> bool:
    try:
        out = subprocess.run([IOREG, "-c", "IOHIDSystem", "-d", "4"], capture_output=True,
                             text=True, timeout=3, env={}).stdout
        m = re.search(r'"HIDIdleTime"\s*=\s*(\d+)', out)
        if m and int(m.group(1)) / 1e9 > IDLE_LIMIT_SECONDS:
            return True
        out2 = subprocess.run([IOREG, "-n", "Root", "-d", "1"], capture_output=True,
                              text=True, timeout=3, env={}).stdout
        if re.search(r'"IOConsoleLocked"\s*=\s*Yes', out2):
            return True
    except Exception:
        return False
    return False


# --------------------------------------------------------------------------- #
# Entry points
# --------------------------------------------------------------------------- #

def real_home() -> str:
    return pwd.getpwuid(os.getuid()).pw_dir


def emit(dec):
    if dec is None:
        return
    json.dump({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": dec.kind,
        "permissionDecisionReason": dec.reason,
    }}, sys.stdout)


def hook_main() -> int:
    raw = sys.stdin.read()
    try:
        event = json.loads(raw)
    except Exception:
        return 0
    home = real_home()
    guard = Guard(home, user_name=pwd.getpwuid(os.getuid()).pw_name)
    try:
        emit(guard.decide(event))
    except Exception:
        guard.log("exception: " + traceback.format_exc().replace("\n", " | ")[-1500:])
        low = raw.casefold()
        mode = event.get("permission_mode") if isinstance(event, dict) else None
        if "/library" in low or any(w in low for w in PROVIDER_WORDS) or \
                mode in ("bypassPermissions", "dontAsk"):
            emit(Decision("deny", "Blocked by drive-guard: the guard hit an internal error, so "
                                  "it refused (fail-safe)."))
        elif isinstance(event, dict) and event.get("tool_name") in (
                "Bash", "Write", "Edit", "MultiEdit", "NotebookEdit") or \
                str(event.get("tool_name", "")).endswith("run_in_terminal"):
            emit(Decision("ask", "drive-guard hit an internal error and could not check this; "
                                 "approve only if you know where it writes."))
    return 0


def cli_main(argv) -> int:
    home = real_home()
    guard = Guard(home, user_name=pwd.getpwuid(os.getuid()).pw_name)
    cmd = argv[0]
    if cmd == "list":
        data = guard.load()
        if not data["approvals"]:
            print("No approved cloud folders.")
        for a in data["approvals"]:
            print("%-10s %s  (approved %s)" % (a["scope"], a.get("display", a["path"]),
                                               a.get("approved_at", "?")))
        return 0
    if cmd == "revoke":
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            print("revoke must be run by you in an interactive terminal.", file=sys.stderr)
            return 2
        if len(argv) < 2:
            print("usage: drive_guard.py revoke <folder>", file=sys.stderr)
            return 2
        p = guard.expand(argv[1], os.getcwd(), {})
        if p is None:
            print("Could not understand that folder.", file=sys.stderr)
            return 2
        c = guard.canon(os.path.realpath(p))
        removed = []

        def drop(d):
            keep = []
            for a in d["approvals"]:
                if a["path"] == c or a["path"].startswith(c + "/"):
                    removed.append(a.get("display", a["path"]))
                else:
                    keep.append(a)
            d["approvals"] = keep
        guard.update_store(drop)
        print("Revoked:" if removed else "Nothing to revoke for that folder.")
        for r in removed:
            print("  " + r)
        return 0
    if cmd == "--test-dialog":
        res = show_dialog("Claude Code: drive-guard test",
                          "This is a test of the approval dialog. Nothing is recorded.",
                          "~/test", 60, "Allow")
        print(json.dumps(res))
        return 0
    print(__doc__)
    return 2


def main() -> int:
    signal.signal(signal.SIGTERM, _on_term)
    if len(sys.argv) > 1:
        return cli_main(sys.argv[1:])
    return hook_main()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception:
        sys.exit(1)   # onFailure: block turns this into a refusal
