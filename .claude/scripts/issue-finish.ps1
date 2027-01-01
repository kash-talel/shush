# Step 3 of /issue: check the outcome on GitHub, park failures, clean up, print the banner.
# The dispatcher saves each agent's final report to a file and passes the paths in order
# (runner first, reviewer second). Nothing here trusts a report where GitHub can answer.
#
# Usage:  powershell -NoProfile -File .claude/scripts/issue-finish.ps1 -Number N -Runner claude
#             -Target sonnet -Report <worker.txt>[,<reviewer.txt>] [-Worktree <dir>]
#
# Outcomes:
#   DONE      issue closed by a merged PR            -> worktrees removed (one with work that is not
#             pushed only when the report names the merged PR: an older merge does not hold this work)
#   NO_CHANGE runner said DONE with PR: none, and the issue is closed as completed (main already had
#             it) -> success; a worktree with unpushed work is kept. Still open -> FAILED.
#             Merge policy `review` and not closed by a merged PR: nobody checked that claim -> issue
#             reopened, BLOCKED
#   ESCALATE  PR open with needs-review              -> worktrees removed (as for DONE), owner question shown
#   PENDING_MERGE  PR open, reviewer APPROVE, not merged -> issue not labelled; PR ai-review -> needs-review; merge command shown
#   BLOCKED   runner said BLOCKED                     -> issue labelled blocked + comment
#   SETUP     runner or reviewer said SETUP (or hit full build slots), or agy ran out of quota
#             -> NOT labelled (pipeline problem, not the issue's), comment + banner name the fix,
#             so the next /issue picks the issue (or its ai-review PR) again
#   (another run took the issue over, by the run id in a report's file name -> LOST: touches nothing)
#   (GitHub cannot be read -> no outcome: says so, labels nothing, removes nothing)
#   FAILED    anything else                           -> issue labelled agent-failed + comment
# FAILED/BLOCKED worktrees are kept unless their work is fully pushed (then the PR holds it).
# A Claude Code agent lock a finished agent left behind is released by issue-worktree.ps1 -Remove.
# The owner removes blocked / agent-failed to let /issue pick the issue up again.
# A PR left to the owner is merged with merge-pr.ps1 -Reviewed -Head <the commit the reviewer
# reported>, or on GitHub when it touches review.ownerOnlyPrefixes (merge-pr.ps1 refuses those).
# When unpushed work was kept, pushing it makes a commit nobody reviewed: back to the pr-reviewer.
# "Try it" (DONE, ESCALATE) is project.json finish.tryCommand with {ref} replaced by origin/main or
# the PR branch; nothing is printed when it is not set.

param(
    [Parameter(Mandatory = $true)][int]$Number,
    [string]$Runner = 'claude',
    [string]$Target = '',
    [string[]]$Report = @(),
    [string]$Worktree = ''
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Policy.ps1')
. (Join-Path $PSScriptRoot 'Hydrogen.ps1')   # Get-AgyLimit
. (Join-Path $PSScriptRoot 'Claim.ps1')
$main = Split-Path ([IO.Path]::GetFullPath((& git -C $PSScriptRoot rev-parse --path-format=absolute --git-common-dir).Trim())) -Parent
function E([int]$cp) { [char]::ConvertFromUtf32($cp) }   # emoji without non-ASCII source bytes

# --- parse the reports: last value of each KEY wins (reviewer after runner) ---
$Report = @($Report | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ })   # -File passes "a","b" as one string
$run = @($Report | ForEach-Object { if ((Split-Path $_ -Leaf) -match "^report-$Number-([0-9a-f]{8})-") { $Matches[1] } }) | Select-Object -First 1
if (-not (Complete-Claim $Number $run)) {   # else the claim is gone: this run is over, whatever the outcome
    Write-Output "LOST: another /issue run has taken over issue #$Number, so this one stopped. Nothing was labelled or removed."
    exit 0
}
$f = @{}; $worktrees = New-Object System.Collections.Generic.List[string]
$reportText = ''
foreach ($r in $Report) {
    if (-not $r -or -not (Test-Path -LiteralPath $r)) { continue }
    $text = [IO.File]::ReadAllText($r)
    $reportText += $text.Trim() + "`n`n"
    foreach ($line in ($text -split "`r?`n")) {
        if ($line -match '^\s*(STATUS|VERDICT|PR|HEAD|WORKTREE|FILED|SKILLS|NOT TESTED|QUESTION|SUMMARY|FIXED)\s*:\s*(.*)$') {
            $k = $Matches[1]; $v = $Matches[2].Trim()
            if ($k -eq 'WORKTREE' -and $v) { $worktrees.Add($v) }
            elseif ($k -eq 'FILED' -and $f[$k] -and $v -and $v -ne 'none') { $f[$k] = "$($f[$k]),$v" }
            elseif ($k -ne 'FILED' -or -not $f[$k] -or $f[$k] -eq 'none') { $f[$k] = $v }
        }
    }
}
if ($Worktree) { $worktrees.Add($Worktree) }
$status = if ($f['VERDICT']) { $f['VERDICT'] } elseif ($f['STATUS']) { $f['STATUS'] } else { 'FAILED' }
$status = ($status -split '[\s|]')[0].ToUpper()

# --- what GitHub says ---
# A failed read must not look like "not done": that would park a run that may have succeeded.
function Read-GitHub([string]$What, [scriptblock]$Call) {
    foreach ($try in 1..3) {
        $text = (Invoke-Quiet $Call) -join "`n"
        if ($LASTEXITCODE -eq 0 -and $text) { try { return @{ Json = ($text | ConvertFrom-Json) } } catch { } }
        if ($try -lt 3) { Start-Sleep -Seconds 3 }
    }
    $line = '=' * 70
    Write-Host "$line`nSETUP PROBLEM: Issue #${Number}: GitHub could not be read (gh $What failed 3 times), so the outcome is unknown.`nNothing was labelled and no worktree was removed. Check the network and 'gh auth status', then run issue-finish.ps1 again with the same arguments.`n`n$($reportText.TrimEnd())`n$line"
    exit 0
}
$issue = (Read-GitHub 'issue view' { gh issue view $Number --json number,title,labels,state,stateReason,closedByPullRequestsReferences }).Json
$prNum = $null
if ($f['PR'] -match '/pull/(\d+)') { $prNum = [int]$Matches[1] }
if (-not $prNum) {
    $hit = @((Read-GitHub 'pr list' { gh pr list --state all --limit 200 --json number,headRefName }).Json | ForEach-Object { $_ } |
        Where-Object { $_.headRefName -like "fix/issue-$Number-*" } | Sort-Object { -[int]$_.number })
    $prNum = if ($hit.Count) { [int]$hit[0].number } else { $null }
}
$pr = if ($prNum) { (Read-GitHub 'pr view' { gh pr view $prNum --json number,state,url,labels,headRefName,headRefOid }).Json } else { $null }
# GitHub lists open and closed PRs as "closing" an issue too, so ask for the state of each one.
# Not for an open issue: nothing below needs it, and a PR that cannot be read would hide the outcome.
$linked = @($issue | Where-Object { $_.state -eq 'CLOSED' } | ForEach-Object { $_.closedByPullRequestsReferences } | Where-Object { $_ } | ForEach-Object {
        $ref = if ($_.url) { [string]$_.url } else { [string]$_.number }
        if ($pr -and $ref -in [string]$pr.url, [string]$pr.number) { [string]$pr.state } else { [string](Read-GitHub 'pr view' { gh pr view $ref --json state }).Json.state } })
if ($pr) { $linked += [string]$pr.state }
# $ownPr: the report names this PR, so the run's work is in it, and only that PR counts. A run that says
# "PR: none" merged nothing, whatever was merged for the issue before. A report without a PR line (the agent
# died) says nothing: then any merged PR of the issue counts, unless one is still open.
$ownPr = $pr -and $f['PR'] -match "/pull/$($pr.number)\b"
$isMerged = if ($ownPr) { $pr.state -eq 'MERGED' } elseif ($f['PR'] -match '^none\b') { $false } else { $linked -contains 'MERGED' -and $linked -notcontains 'OPEN' }
$prLabels = if ($pr) { @($pr.labels | ForEach-Object { $_.name }) } else { @() }

# agy out of quota: remember it, so issue-next.ps1 gives the docs issue to Claude next time.
$agyOut = $Runner -eq 'agy' -and $status -eq 'FAILED' -and -not ($pr -and $pr.state -eq 'OPEN') -and $reportText -match $AgyLimitText
if ($agyOut) { Set-AgyLimit }

$outcome =
    # NO_CHANGE: the report must say so and GitHub must agree. An open PR for the issue means work is left
    # over. Before DONE: a reopened issue still lists the PR that was merged for it back then.
    if ($issue.state -eq 'CLOSED' -and $issue.stateReason -eq 'COMPLETED' -and $status -eq 'DONE' -and
        $f['PR'] -match '^none\b' -and $linked -notcontains 'OPEN') { 'NO_CHANGE' }
    elseif ($issue.state -eq 'CLOSED' -and $isMerged) { 'DONE' }
    elseif ($pr -and $pr.state -eq 'OPEN' -and $prLabels -contains 'needs-review') { 'ESCALATE' }
    elseif ($pr -and $pr.state -eq 'OPEN' -and $status -eq 'APPROVE') { 'PENDING_MERGE' }   # reviewer approved, merge not done yet
    elseif ($status -eq 'BLOCKED') { 'BLOCKED' }
    elseif ($agyOut) { 'SETUP' }
    # The reviewer got no build slot: the PR keeps ai-review and the next /issue resumes the review.
    elseif ($f['VERDICT'] -and $status -eq 'SETUP' -and $pr -and $pr.state -eq 'OPEN') { 'SETUP' }
    # A run that never got a build slot says nothing about the issue: do not park it (#184 was).
    # Only an OPEN PR counts (a closed PR from an earlier attempt must not turn SETUP into FAILED), and
    # the slot-text fallback applies only to a report with no STATUS/VERDICT line: a runner that said
    # FAILED after getting a slot on retry must still be parked, or /issue would loop on it.
    elseif (-not ($pr -and $pr.state -eq 'OPEN') -and ($status -eq 'SETUP' -or
            (-not $f['STATUS'] -and -not $f['VERDICT'] -and $reportText -match '(cargo target|build) slots (are|were) (all )?leased|all \d+ (cargo target|build) slots'))) { 'SETUP' }
    else { 'FAILED' }

# "Already fixed" on a high-risk issue is the owner's to confirm. The worker is told to leave such an issue
# open (issue-worker.md); this catches one that closed it all the same. Not when a merged PR closed it (someone
# else's, during the run): the merge gate checked that one. If GitHub does not say so, it is reopened.
$reopenNote = ''
if ($outcome -eq 'NO_CHANGE') {
    $policy = Get-MergePolicy $issue
    $closer = ''
    if ($policy.merge -eq 'review') {
        $query = 'query($owner:String!,$repo:String!,$n:Int!){repository(owner:$owner,name:$repo){issue(number:$n){timelineItems(last:1,itemTypes:CLOSED_EVENT){nodes{... on ClosedEvent{closer{... on PullRequest{state}}}}}}}}'
        $text = (Invoke-Quiet { gh api graphql -F 'owner={owner}' -F 'repo={repo}' -F "n=$Number" -f "query=$query" }) -join "`n"
        if ($LASTEXITCODE -eq 0) { try { $closer = [string]@(($text | ConvertFrom-Json).data.repository.issue.timelineItems.nodes)[0].closer.state } catch { } }
    }
    if ($policy.merge -eq 'review' -and $closer -ne 'MERGED') {
        $outcome = 'BLOCKED'
        Invoke-Quiet { gh issue reopen $Number } | Out-Null
        $reopenNote = "The runner closed this issue as already fixed, but it needs a review ($($policy.why)) and nobody checked that. " +
            $(if ($LASTEXITCODE -eq 0) { 'It was reopened. ' } else { 'Reopening it FAILED: please reopen it on GitHub. ' }) +
            'Close it if you agree, or else comment what is still missing.'
    }
}

# --- park a non-success so the next /issue moves on ---
if ($outcome -eq 'BLOCKED' -or $outcome -eq 'FAILED') {
    $label = if ($outcome -eq 'BLOCKED') { 'blocked' } else { 'agent-failed' }
    $why = if ($f['QUESTION'] -and $f['QUESTION'] -ne 'none') { $f['QUESTION'] } elseif ($f['SUMMARY']) { $f['SUMMARY'] } else { 'the runner returned no report' }
    if ($reopenNote) { $why = "$reopenNote`n`n$why" }
    $body = Write-BodyFile ("**/issue run $($outcome.ToLower())** ($Runner/$Target, status ``$status``).`n`n$why`n`n" +
        "Remove the ``$label`` label to let ``/issue`` pick this issue up again.")
    & gh issue edit $Number --add-label $label | Out-Null
    & gh issue comment $Number --body-file $body | Out-Null
    Remove-Item $body -ErrorAction SilentlyContinue
}
if ($outcome -eq 'SETUP') {
    $why = if ($f['SUMMARY']) { $f['SUMMARY'] } else { 'the runner could not set up its worktree' }
    $body = Write-BodyFile ("**/issue run hit a setup problem** ($Runner/$Target, status ``$status``). This is not a failure of this issue, so it was **not** labelled ``agent-failed``; the next ``/issue`` will pick it up again.`n`n$why")
    & gh issue comment $Number --body-file $body | Out-Null
    Remove-Item $body -ErrorAction SilentlyContinue
}
# An approved PR left open waits for the owner's merge: needs-review parks it (issue-next.ps1), so the
# next /issue does not send it back to the reviewer again with ai-review (e.g. a refused merge, #254).
if ($outcome -eq 'PENDING_MERGE') {
    & gh pr edit $pr.number --remove-label ai-review --add-label needs-review | Out-Null
}

# --- worktrees ---
# From here on the work is best effort and every native call is judged by its exit code: 'Continue'
# so a stderr line (Windows PowerShell 5.1 turns it into a terminating error under 'Stop', even with
# 2>$null) cannot crash the script before the banner, e.g. `git branch -D` of a branch still checked
# out in a kept worktree, or `git merge --ff-only` refused by the owner's local changes.
$ErrorActionPreference = 'Continue'
$removed = @(); $kept = @()
$unsaved = @()   # the part of $kept that holds (or may hold) work the PR does not have
foreach ($wt in ($worktrees | Select-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $wt)) { continue }
    $pushed = $false
    if (-not ($outcome -eq 'DONE' -and $ownPr)) {
        # A git failure must mean "keep it": empty output from a failed command is not "clean".
        $dirty = @(& git --no-optional-locks -C $wt status --porcelain 2>$null | Where-Object { -not (Test-IgnoredDirty $_) })
        $statusOk = ($LASTEXITCODE -eq 0)
        $unpushed = @(& git -C $wt log HEAD --not --remotes --oneline 2>$null)
        $logOk = ($LASTEXITCODE -eq 0)
        $pushed = ($statusOk -and $logOk -and $dirty.Count -eq 0 -and $unpushed.Count -eq 0)
    }
    if (($ownPr -and $outcome -in 'DONE', 'ESCALATE') -or $pushed) {
        & powershell -NoProfile -File (Join-Path $PSScriptRoot 'issue-worktree.ps1') -Remove -Path $wt 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $removed += $wt } else { $kept += $wt }
    } else { $kept += $wt }
    if ($kept -contains $wt -and -not $pushed) { $unsaved += $wt }
}
foreach ($b in @(& git -C $main branch --list "fix/issue-$Number-*" "review/issue-$Number*" --format '%(refname:short)')) {
    if ($b) {
        & git -C $main branch -D $b 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) {   # e.g. still checked out in a kept worktree
            $kept += "branch $b"
            $ahead = @(& git -C $main log $b --not --remotes --oneline 2>$null)
            if ($LASTEXITCODE -ne 0 -or $ahead.Count -gt 0) { $unsaved += "branch $b" }
        }
    }
}

# --- main checkout: fast-forward only when it is on main ---
$cur = "$(& git -C $main rev-parse --abbrev-ref HEAD 2>$null)".Trim()
& git -C $main fetch --quiet origin main 2>$null
$fetchOk = ($LASTEXITCODE -eq 0)
$mainNote = if ($cur -ne 'main') { "not updated: main checkout is on $(if ($cur) { $cur } else { 'an unknown branch' })" }
    elseif (-not $fetchOk) { 'not updated: git fetch origin main failed' }
    else {
        & git -C $main merge --ff-only --quiet origin/main 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { 'fast-forwarded' } else { 'not updated: local changes or commits on main block a fast-forward' } }

# --- filed issues: show their live route ---
$filed = @(([string]$f['FILED']) -split '[,\s#]+' | Where-Object { $_ -match '^\d+$' } | Select-Object -Unique)
$filedText = if ($filed.Count -eq 0) { 'none' } else {
    ($filed | ForEach-Object {
        $j = (& powershell -NoProfile -File (Join-Path $PSScriptRoot 'route-issue.ps1') -Number $_) | ConvertFrom-Json
        if ($j) { "#$_ -> $($j.runner)/$($j.target), $($j.merge)" } else { "#$_" } }) -join '; ' }

# --- banner ---
# The line that tells the owner how to merge the open PR: never a raw `gh pr merge` (no CI wait).
function Get-MergeLine([string]$lead) {
    # Unpushed or uncommitted work (e.g. reviewer fixes) was kept: merging now would skip it.
    $hold = if ($unsaved.Count -gt 0) { "$(E 0x26A0)$(E 0xFE0F) Do not merge yet: unpushed work was kept in $($unsaved -join ', ')." }
    if ($hold) {
        return "$hold Push it to the PR branch, then send the PR back to review: gh pr edit $($pr.number) --remove-label needs-review --add-label ai-review, and run /issue $Number"
    }
    # If this check fails, print the command: merge-pr.ps1 makes the same check and fails closed.
    $ownerHits = @()
    try { $ownerHits = @(Get-OwnerOnlyPaths @(Get-PrPaths $pr.number)) } catch { }
    if ($ownerHits.Count -gt 0) {
        return "$(E 0x1F449) $lead on GitHub: $($pr.url) (owner-only paths, merge-pr.ps1 refuses them)"
    }
    # -Reviewed skips checks, so the command names the reviewed commit: anything pushed later is
    # refused (exit 8). A report without HEAD falls back to the PR head as it is now.
    $sha = @(($f['HEAD'] -split '\s')[0], [string]$pr.headRefOid) | Where-Object { $_ -match '^[0-9a-f]{40}$' } | Select-Object -First 1
    if (-not $sha) { return "$(E 0x26A0)$(E 0xFE0F) Cannot tell which commit was reviewed; look at the PR and merge it on GitHub: $($pr.url)" }
    $newer = if ($sha -ne [string]$pr.headRefOid) { ' (the PR has newer commits: this refuses until they are reviewed)' }
    return "$(E 0x1F449) ${lead}: powershell -NoProfile -File .claude/scripts/merge-pr.ps1 -Pr $($pr.number) -Reviewed -Head $sha$newer"
}
$t = $issue.title
$bar = '=' * 70
$url = if ($pr) { $pr.url } else { 'none' }
$reviewed = ($f['VERDICT'] -and $outcome -eq 'DONE')
$lines = @($bar)
switch ($outcome) {
    'DONE' {
        $lines += "$(E 0x2705) COMPLETED: Issue #$Number (""$t"") resolved by $Runner/$Target, PR merged$(if ($reviewed) { ', reviewed and verified by claude/opus' })."
        $lines += "$(E 0x1F517) PR: $url"
        if ($reviewed) { $lines += "$(E 0x1F50E) Not tested: $(if ($f['NOT TESTED']) { $f['NOT TESTED'] } else { 'none' })" }
    }
    'NO_CHANGE' {
        $lines += "$(E 0x2705) COMPLETED: Issue #$Number (""$t"") resolved by $Runner/$Target, no code change needed."
        $lines += "$(E 0x1F4DD) Why: $(if ($f['SUMMARY']) { $f['SUMMARY'] } else { 'the runner gave no reason' })"
        $lines += "$(E 0x1F449) It was closed without a PR, so nobody reviewed it. Reopen the issue if you disagree."
    }
    'ESCALATE' {
        $lines += "$(E 0x2753) YOUR DECISION NEEDED: Issue #$Number (""$t"") by $Runner/$Target, PR open."
        $lines += "$(E 0x1F517) PR: $url"
        $lines += "$(E 0x1F5E3)$(E 0xFE0F) $($f['QUESTION'])"
        $lines += "$(E 0x1F449) Reply here with your answer, or merge as is."
        $lines += Get-MergeLine 'Merge it'
    }
    'PENDING_MERGE' {
        $lines += "$(E 0x23F3) APPROVED, NOT MERGED: Issue #$Number (""$t"") by $Runner/$Target, reviewed and approved by claude/opus; PR still open, now labelled needs-review (waits for you). Not labelled failed."
        $lines += "$(E 0x1F517) PR: $url"
        $lines += "$(E 0x1F50E) Not tested: $(if ($f['NOT TESTED']) { $f['NOT TESTED'] } else { 'none' })"
        $lines += Get-MergeLine 'Merge it'
    }
    'SETUP' {
        $lines += "$(E 0x1F6E0)$(E 0xFE0F) SETUP PROBLEM: Issue #$Number (""$t"") was not $(if ($pr -and $pr.state -eq 'OPEN') { 'reviewed' } else { "worked on by $Runner/$Target" }): $(if ($agyOut) { 'agy is out of quota' } else { 'the pipeline could not set up a worktree' }). Not labelled failed; /issue will pick it again."
        $lines += ''
        $lines += $reportText.TrimEnd()
        $lines += ''
        if ($agyOut) { $lines += "$(E 0x1F449) Run /issue again: Claude takes docs issues while agy is out."; break }
        $slots = @(& powershell -NoProfile -File (Join-Path $PSScriptRoot 'issue-worktree.ps1') -Status 2>$null)
        if ($slots.Count) { $lines += "$(E 0x1F4E6) Build slots now:"; $slots | ForEach-Object { $lines += "   $_" } }
        $lines += "$(E 0x1F449) Before the next /issue, ask Claude to free a slot (a leased worktree it can check is merged or abandoned, removed with issue-worktree.ps1 -Remove)."
    }
    default {
        $lines += "$(E 0x26A0)$(E 0xFE0F) Issue #$Number (""$t"") was not completed by $Runner/${Target}: $outcome, labelled $(if ($outcome -eq 'BLOCKED') { 'blocked' } else { 'agent-failed' })."
        $lines += "$(E 0x1F517) PR: $url"
        if ($reopenNote) { $lines += "$(E 0x1F449) $reopenNote" }
        $lines += ''
        $lines += $reportText.TrimEnd()
        $lines += ''
    }
}
$lines += "$(E 0x1F195) Filed: $filedText"
if ($f['SKILLS'] -and $f['SKILLS'] -ne 'none') { $lines += "$(E 0x1F9E9) Skill suggestion: $($f['SKILLS']) (run /find-skills yourself if you want it)" }
$lines += "$(E 0x1F9F9) Worktrees removed: $($removed.Count)$(if ($kept.Count) { "; kept: $($kept -join ', ')" }); main $mainNote"
$tryCommand = [string]$Project.finish.tryCommand
$ref = if ($outcome -eq 'DONE') { 'origin/main' } elseif ($outcome -eq 'ESCALATE') { "origin/$($pr.headRefName)" }
# A branch name may hold shell characters (; $ &) and this line is meant to be pasted: print only plain ones.
if ($tryCommand -and $ref -match '^[A-Za-z0-9._/-]+$') { $lines += "$(E 0x1F9EA) Try it: $($tryCommand.Replace('{ref}', $ref))" }
$limit = Get-AgyLimit
if ($limit) { $lines += "$(E 0x23F1)$(E 0xFE0F) ${limit}: no Gemini pre-brief or first-pass review until then." }
$lines += "$(E 0x1F4A1) Run ``/issue`` for the next one. It works in the background with a fresh context: no ``/clear`` needed."
$lines += $bar
$lines | ForEach-Object { Write-Output $_ }
exit 0
