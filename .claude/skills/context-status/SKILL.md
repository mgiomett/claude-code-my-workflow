---
name: context-status
description: |
  Show disk-observable session health: active plan, session log freshness,
  hook wiring, auto-memory headroom, and Git state.
  Does NOT report context-window usage — see the status line, or type /context.
author: Claude Code Academic Workflow
version: 2.0.0
allowed-tools: ["Read", "Bash", "Glob"]
---

# /context-status — Session Health

Report what can be verified from disk. **This skill cannot read context-window
usage and must not estimate it.**

## Why no context percentage

Claude Code computes usage as
`(input_tokens + cache_creation_input_tokens + cache_read_input_tokens) / context_window_size`
and exposes it as `context_window.used_percentage` in the JSON it pipes to the
**status line**, and in the **`/context`** command's own output. Neither is
reachable from inside a skill: a skill cannot render the status line, and
`/context` is a slash command the *user* types — a skill cannot invoke it.

The previous version of this skill read a `context-monitor.py` cache that
estimated usage from transcript file size. That estimate was wrong by between
0.5× and 21× against the real figure, and the hook that wrote it has been
retired. Reporting an estimate that far off is worse than reporting nothing.

## Workflow

### Step 1 — Active plan

```bash
ls -t quality_reports/plans/*.md 2>/dev/null | head -3
```

Read the newest; extract status (DRAFT / APPROVED / COMPLETED) and the first
unchecked task.

### Step 2 — Session log freshness

```bash
ls -lt quality_reports/session_logs/*.md 2>/dev/null | head -1
```

Report the filename and how long ago it was modified. `session-logging.md` asks
for updates within ~10 minutes of a decision; flag anything older than an hour
in an active session.

### Step 3 — Hook wiring

Read `.claude/settings.json` and report which of these are configured:
`PreCompact`, `SessionStart[compact|resume]`, `Stop`, `PostToolUse`,
`Notification`. Name any that are missing.

### Step 4 — Auto-memory headroom (this project only)

**Do not aggregate.** `wc -lc ~/.claude/projects/*/memory/MEMORY.md` prints a
`total` line across every project on the machine — 7 of them here, summing to
figures that belong to no single project. Reporting that total as "the current
project" is false.

Resolve the current project's own directory instead. Claude Code derives
`<project>` from the git repository root, with `/` replaced by `-`:

```bash
TOP="$(git rev-parse --show-toplevel 2>/dev/null)"
ENC="$(printf '%s' "$TOP" | tr '/' '-')"
MEM="${CLAUDE_CONFIG_DIR:-$HOME/.claude}/projects/$ENC/memory/MEMORY.md"
[ -f "$MEM" ] && wc -lc "$MEM" || echo "no auto-memory index resolved"
```

Then branch on what was resolved:

- **Resolved and the file exists** → report **that one file**: its path, lines,
  bytes, and headroom against **200 lines / 25,000 bytes** (whichever binds
  first). Warn above 80 % of either. Content past the limit is silently dropped
  at load.
- **Resolved, no file yet** → say "no auto-memory index for this project yet".
  Do not fall back to a wildcard.
- **Not in a git repo, `autoMemoryDirectory` is set, or the resolved path is
  missing while other project directories exist** → do **not** guess. Report the
  ambiguity, list the candidates found with their individual paths, lines and
  bytes — never a total — and tell the user to run `/memory`, which resolves the
  active directory authoritatively.

### Step 5 — Git state

```bash
git branch --show-current
git status --porcelain | wc -l
git log --oneline -5
```

### Step 6 — Report

```
Session Health
──────────────────────────────────────────────
Plan          <file>  [DRAFT|APPROVED|COMPLETED]
              next: <first unchecked task | none>
Session log   <file>  (modified <N> minutes ago)
Hooks         PreCompact <ok|MISSING>  SessionStart <ok|MISSING>
              Stop <ok|MISSING>  PostToolUse <ok|MISSING>
Auto-memory   <path-of-THIS-project's-MEMORY.md>
              <L> / 200 lines, <B> / 25,000 bytes  [<pct>% of the load limit]
              (or: "ambiguous — N candidates found, run /memory")
Git           <branch>, <N> uncommitted, HEAD <sha> <subject>

Context usage is not shown here and cannot be read by a skill.
The status line shows it live; type /context yourself for the full breakdown.
```

## Notes

- Every figure above comes from disk or from `git`. Nothing is estimated.
- Auto-memory figures are for **one** resolved project. Never sum across
  `~/.claude/projects/*/` — that total describes no project that exists.
- Compaction proximity is **not** reported: it depends on live context, which
  this skill cannot see. Do not infer it from session length or log size.
- If you want a persistent readout, the status line already carries it.
