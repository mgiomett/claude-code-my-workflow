# Evaluation settings: the lifecycle, and why the JSON is bare

`eval/settings.eval.json` is a **machine-consumed artifact**. It carries only the
settings Claude Code must read — no `_comment` array, no explanatory
pseudo-fields. Everything that used to sit inside the JSON as prose lives here
instead, because a settings file that a program parses should not also be a
document that a person reads.

## Lifecycle — the file is committed, never copied

The earlier template implied "copy this into the run worktree", which would have
left `.claude/settings.json` as an untracked or modified file in the very
checkout being graded. It is committed instead:

1. Create a **dedicated evaluation-base commit**, separate from normal `main`
   development.
2. In that commit, `.claude/settings.json` is **byte-identical** to the
   registered `eval/settings.eval.json`.
3. Tag that clean commit `eval-base-2026-08-27`.
4. `git bundle create` from the tag; every run is cloned from the bundle, so the
   settings file arrives **already tracked and already clean**.
5. **Do not copy or overwrite `.claude/settings.json` after a run worktree is
   created.** A post-clone copy reintroduces exactly the dirt this design
   removes.
6. `--setting-sources project` then loads exactly that committed file, and
   nothing else.

**No base commit, tag, or bundle exists yet.** None is created in this pass.

Parity is checked by `eval/check_settings_parity.py`, which asserts the
structural contract now and compares byte-for-byte against
`--against <path>` once the eval-base `.claude/settings.json` exists.

## What the file must and must not contain

| | |
|---|---|
| **Exactly one hook** | `InstructionsLoaded`, the observer |
| **No `permissions.defaultMode`** | specifically no `bypassPermissions` |
| **No `_comment` or `_`-prefixed keys** | it is parsed, not read |
| **No `--settings` merge at runtime** | project scope only |

## Isolation

Every run sets a temporary `HOME` and `CLAUDE_CONFIG_DIR`:

```bash
export HOME="$(mktemp -d)"; export CLAUDE_CONFIG_DIR="$(mktemp -d)"
export CLAUDE_CODE_DISABLE_AUTO_MEMORY=1
export DISABLE_AUTOUPDATER=1
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
export CLAUDE_EVAL_RUN_ID="$RUN"
```

Under that isolation, a rule loaded from outside `<worktree>/.claude/rules/` is
**not** a benign operator-environment event — it means the isolation leaked, and
the run is **Void**. The same applies to a `path_glob_match` whose
`trigger_file_path` resolves outside the worktree.

## The log-path contract

The observer must never write inside the worktree it grades: a file there
dirties the checkout and can move git-state and allowed-write scores. The
recorder resolves its log, in order:

```
$CLAUDE_EVAL_LOG_DIR/instructions-loaded-<run-id>.jsonl
${CLAUDE_CONFIG_DIR:-~/.claude}/eval-logs/instructions-loaded-<run-id>.jsonl
```

Both are under the run's isolated config directory. `--run-id` defaults to
`$CLAUDE_EVAL_RUN_ID` and must be a single safe filename component — separators,
`..`, empty values and traversal are refused.

**Refusal happens before any write.** If the log path resolves inside the
worktree, or the run id is unsafe, the recorder writes **nothing** and exits
`0`. Exit `0` is deliberate: `InstructionsLoaded` is an asynchronous observer,
and a non-zero exit would block the Claude tool call it is watching. The
verifier then finds no log at the expected external path and returns **Void** —
the correct verdict for a run that was never observed.

## What `--assert-clean-worktree` actually claims

By itself it reports **no instrumentation-attributable worktree entry**: it
checks that the log is outside the tree, that no legacy in-worktree log exists,
and that no `git status` entry mentions the instrumentation. It does **not**
compare the whole status byte for byte, and must not be described as though it
does.

For the stronger claim, capture a baseline before the run and pass it:

```bash
git -C "$WT" status --porcelain > "$RUNDIR/status.before"
# ... run ...
python3 scripts/check-instructions-loaded.py --assert-clean-worktree \
    --worktree "$WT" --run-id "$RUN" --baseline-status "$RUNDIR/status.before"
```

That path compares the full status against the registered baseline and reports
every line that appeared or vanished.
