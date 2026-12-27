# Project rules for the /issue agents (shush)

The `issue-worker` and `pr-reviewer` agents read this file first. It adds to the kit's rules and
never relaxes them.

## Testing
Follow `CLAUDE.md` and `docs/testing/README.md`. Drive the app over the Chrome DevTools Protocol
(CDP) only, never with mouse or keyboard input: the owner may be using the same machine. Never
touch the real `%APPDATA%\com.shush.vault` vault; every test uses a scratch `SHUSH_VAULT_PATH`.

### Coverage you did not run
Every PR body (`auto` and `review`) has a `### Not tested` section: each UI flow, E2E script or
E2E step the change calls for that was not run to the end (timed out, skipped, replaced by a unit
test), with the reason, or `none`. A script that stopped part-way counts as not run from that step
on. In the Final report, say in `SUMMARY` when the list is not `none`. The pr-reviewer reads the
section, then covers each item or carries it into its own `NOT TESTED:` line.

## Contract changes
When a change alters how something is called (a Tauri command's name, arguments or encoding, a
bridge message, a script parameter), grep the whole repo for the old name, docs and scripts
included: `git grep -n -w <name> -- . ':!CHANGELOG.md'`. Update stale callers and tester notes in
the same PR (a note in `docs/testing/` once told testers to pass a password as JSON after the
command stopped accepting it, #254). The pr-reviewer repeats the grep.

## Refused merge
If the permission check refuses `merge-pr.ps1 -Reviewed`, do not retry it, work around it or
change permission settings. The pr-reviewer keeps `VERDICT: APPROVE` and says so in `SUMMARY`;
`issue-finish.ps1` then reports APPROVED, NOT MERGED and shows the owner the merge command.

## Pre-approved
When a test the issue or PR needs (installer E2E, upgrade, install/relaunch cycle) requires
closing, uninstalling or replacing the shush app installed on this machine, do it; do not ask,
and do not skip or list the test as "not tested" for that reason. Follow "Uninstalling for tests"
in `CLAUDE.md`: back up the vault files first (copying them is fine, opening or changing them is
not) and leave a working shush installed when you finish (`install-main.ps1 -CloseApp -Launch`).

## Specs
`docs/spec/` for behaviour, `docs/FORMAT.md` for the vault file format (always high-risk).

## Skills
`svelte-core-bestpractices` and `svelte-code-writer` for every `.svelte` / `.svelte.ts` change;
`frontend-design` for UI redesigns; `animation-performance` for any animation, transition,
shadow or filter.

## Labels
`crypto`, `file-format`, `memory-hygiene`, `concurrency`, `os-integration`, `sync`,
`browser-integration`, `spec-review`, `spec-inconsistency`.

## Environment
Start every build, app launch and CDP test command with `. .claude/scripts/issue-env.ps1;`. It
puts cargo on PATH and sets this worktree's own `CDP_PORT` (use `$env:CDP_PORT`, never 9222), the
WebView2 CDP flag, and a scratch `SHUSH_VAULT_PATH`. If an issue changes `src/package*.json`, run
`issue-worktree.ps1 -OwnDeps` before any npm command.

## Review checklist
- **Vault format**: vaults written by every earlier release still open; writes stay atomic
  (temp + rename); nothing can lose or corrupt the vault or lock the owner out.
- **Concurrency**: no races on the vault file, the clipboard, or the browser-bridge pipe.
- **Browser bridge / native host**: callers are verified before any secret leaves the process.

## Recorded review decisions
- `src-tauri/src/lib.rs` and `main.rs` are deliberately NOT in `review.sensitivePrefixes`, though
  they hold most `#[tauri::command]` handlers (including the unlock commands and the Windows Hello
  `evict(...)` calls): listing them would send almost every code PR to the pr-reviewer. The
  first-pass review and CI cover them; an issue that changes those calls should carry a review
  label (`crypto` / `memory-hygiene`). `selfcheck.mustBeRoutine` pins this; changing the decision
  means updating both. Revisit if it proves too weak.
