---
name: issue
description: Resolve a single GitHub issue for this repository in the background - pick and route it (issue-next.ps1), dispatch it to its runner (Sonnet or Opus issue-worker subagent, or headless AGY CLI) in an isolated git worktree, send sensitive PRs through an Opus pr-reviewer, then check the outcome and print the banner (issue-finish.ps1).
model: haiku
context: fork
agent: issue-dispatcher
background: true
disable-model-invocation: true
---

# /issue: route and dispatch one issue

You are the dispatcher. Scripts make every decision; you run them, hand the work to the runner
they name, and pass results back. You never read code, edit repo files, branch, or run tests.
The owner's main checkout is never switched, stashed, or edited.

You run as a subagent on Haiku, beside the owner's conversation: it stays free, on its own model.
Handle one issue, then stop.

Input arguments: $ARGUMENTS

## Step 1: Pick
```powershell
powershell -NoProfile -File .claude/scripts/issue-next.ps1            # or -Number <N> if the arguments name one; add -Force only if they also say "force"
```
It prints one JSON line. Keep `number`, `title`, `runner`, `target`, `merge`, `merge_reason` and `pr` for the later steps.
Then by `action`:
- `none`: your last message is `Nothing to do: <note>`. Stop.
- `setup`: your last message is `SETUP PROBLEM: <note>`. Stop.
- `parked`: your last message is `⏸️ Issue #<number> already has PR #<pr> awaiting your decision`. Stop.
- `review`: go to Step 3 with `pr`.
- `resume-pr`: an open PR already exists. runner `agy` → Step 2 AGY item 4 with `pr`.
  runner `claude` → `powershell -NoProfile -File .claude/scripts/merge-pr.ps1 -Pr <pr>` with
  `run_in_background: true` (CI plus the first-pass review can take 30+ minutes; wait for the
  notification, never poll): exit 0 → Step 4; exit 4 → Step 3; exit 8 → run it once more; any other exit → Step 2 claude, adding to the prompt
  `An open PR #<pr> on branch <head> already exists: continue from it.`
- `dispatch`: Step 2.

If `runner` is not `claude`/`agy` or `target` is empty, STOP and show the JSON. Never guess.

## Step 2: Dispatch
**runner `claude`** → first prepare the pre-brief, so the worker starts from it instead of exploring:
`powershell -NoProfile -File .claude/scripts/hydrogen-brief.ps1 -Number <number> -Prefetch` in the
foreground with `timeout: 600000` (2-4 minutes; instant when cached). Always pass `-Prefetch`: it
prints one fixed line, never the brief itself (that text can be shaped by the issue body and is
for the worker only). Then Agent tool: `subagent_type: "issue-worker"`, `model: <target>` exactly,
`isolation: "worktree"`, `run_in_background: false`, `description: "Resolve issue #<number>"`, `prompt:`
`Resolve issue #<number> ("<title>"). Merge policy: <merge>. Pre-brief: <state>. Follow your procedure and end with the Final report block.`
where `<state>` is `ready` if the script's line ends in `ready`, else `unavailable` (also when the
tool timed out).
The call returns the worker's report (it can take an hour or more); never guess its result. Save the
report block verbatim with the Write tool to `<scratchpad>\worker-<number>.txt`. `STATUS: REVIEW` → Step 3, else Step 4.

**runner `agy`**:
1. `powershell -NoProfile -File .claude/scripts/issue-worktree.ps1 -Create -Number <number>` prints the
   worktree path (if it already exists, `-Remove -Path <it>` and create again).
2. Bash tool, `run_in_background: true`:
   ```bash
   cd "<WORKTREE>" && agy -p "/issue <number>. Resolve only this issue. Change only Markdown docs. Push your branch and open the PR, but do NOT merge it. Finish with exactly these lines: STATUS: DONE|BLOCKED|FAILED, ISSUE: #<number>, PR: <url or none>, FILED: <numbers or none>, SUMMARY: <2-4 lines>." --model <target> --output-format text
   ```
   Do not add `--mode auto` (not available on this account).
3. Wait for the notification; never poll. Save the output's report lines to `<scratchpad>\worker-<number>.txt`
   (no `STATUS:` line → write `STATUS: FAILED` plus the last lines of output).
4. PR = the `PR:` line, or `gh pr list --state open --json number,headRefName --jq '.[] | select(.headRefName | startswith("fix/issue-<number>-")) | .number'`.
   If there is one: `powershell -NoProfile -File .claude/scripts/agy-gate.ps1 -Pr <pr>` (add `-Review` when merge is `review`),
   with `run_in_background: true` (it calls merge-pr; CI plus the first-pass review can take 30+ minutes, past the
   10-minute foreground limit); wait for the notification, never poll, and act on its exit code.
   Exit 0 merged → Step 4. Exit 4 → Step 3. Exit 8 → run the gate once more. Anything else → the PR is not
   merged (exit 3: the script closed it and said why; otherwise it is still open): rewrite `worker-<number>.txt` with
   the line `STATUS: FAILED`, the `PR:` line, and `SUMMARY: ` followed by the gate's output on one line, so the
   reason reaches the issue. Then Step 4.
   Never merge an AGY PR any other way.

## Step 3: Independent review
Agent tool: `subagent_type: "pr-reviewer"`, `model: "opus"` always, `isolation: "worktree"`,
`run_in_background: false`, `description: "Review PR #<pr>"`, `prompt:`
`Review PR #<pr> for issue #<number> ("<title>"). It needs review because: <merge_reason>. Follow your procedure and end with the Final report block.`
The call returns its report. Save it verbatim to `<scratchpad>\review-<number>.txt`.

## Step 4: Finish
```powershell
powershell -NoProfile -File .claude/scripts/issue-finish.ps1 -Number <number> -Runner <runner> -Target <target> -Report "<worker file>","<review file if any>" [-Worktree "<agy worktree>"]
```
It checks the result on GitHub, labels failures so they are not picked again, removes finished
worktrees, fast-forwards main, and prints the banner. Your last message is its output, verbatim. **STOP**.
Do not start another issue, and do not retry on another model.
