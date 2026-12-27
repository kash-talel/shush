# The ONLY way an /issue runner merges a PR. Agents never call `gh pr merge` themselves.
#
#  1. Unless -Reviewed: a PR labelled ai-review/needs-review, or whose diff touches a sensitive
#     path (Policy.ps1), is NOT merged: it gets the ai-review label and exit 4.
#     Otherwise the Gemini first pass (hydrogen-review.ps1) runs beside the CI wait; any finding
#     labels the PR ai-review and exits 4 instead of merging. If Hydrogen is unavailable the merge
#     goes ahead on CI alone (the output says so), unless project.json review.firstPassUnavailable
#     is "review": then anything but a clean or skipped first pass also labels ai-review, exit 4.
#     With -Reviewed: a PR touching review.ownerOnlyPrefixes is still NOT merged. It gets
#     needs-review and exit 7; the owner merges it on GitHub. Without -Reviewed it goes to the
#     pr-reviewer first (exit 4). The owner's rules are read from origin/main, at the start and
#     again just before the merge, so a rule added during the CI wait counts.
#  2. Waits for the REQUIRED CI checks on GitHub (clean machine, not the agent's warm build).
#     A failed run of the check named by project.json ciRetryJob is re-run once (flaky tests); a second failure is final.
#  3. Squash-merges without --admin, so the branch ruleset is honoured, and only the commit that was
#     checked in step 1: a push during the wait is never merged (exit 8).
#
# Usage:  powershell -NoProfile -File .claude/scripts/merge-pr.ps1 -Pr <number> [-Reviewed [-Head <sha>]]
#         -Reviewed: only the pr-reviewer agent passes this, after its APPROVE verdict.
#         -Head: the commit it approved; anything else at the PR head is exit 8.
# Exit:   0 merged (or already merged)   4 needs review (labelled ai-review, not merged: sensitive
#         paths, a first-pass finding, or no first pass where the project requires one)
#         5 CI failed or timed out (a failed run is followed by a ci-digest.ps1 digest: key log
#           lines, then Hydrogen's cause/fix leads; adds up to ~10 minutes)
#         6 conflicts with main (rebase, verify, push, rerun)
#         7 approved, but only the owner may merge it (labelled needs-review)
#         8 the PR head is not the commit that was checked (not merged: run the gate again)
#         1 other error
# Output is a few lines on purpose: CI polling never reaches the agent's context.

param(
    [Parameter(Mandatory = $true)][int]$Pr,
    [switch]$Reviewed,
    [string]$Head = '',
    [int]$TimeoutMinutes = 30
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Policy.ps1')

function View { (& gh pr view $Pr --json number,state,url,headRefName,headRefOid,labels,mergeable) | ConvertFrom-Json }

$p = View
if ($p.state -eq 'MERGED') { Write-Output "MERGED #$Pr already ($($p.url))"; exit 0 }
if ($p.state -ne 'OPEN') { Write-Output "ERROR #${Pr} is $($p.state)"; exit 1 }

# Read before the paths: everything below is about this commit, and only this commit is merged.
$checked = [string]$p.headRefOid
if ($checked -notmatch '^[0-9a-f]{40}$') { Write-Output "ERROR #${Pr}: cannot read the PR head"; exit 1 }
if ($Head -and $Head -ne $checked) { Write-Output "MOVED #${Pr}: the head is $checked, not the approved $Head"; exit 8 }
$paths = @(Get-PrPaths $Pr)

if (-not $Reviewed) {
    $labels = @($p.labels | ForEach-Object { $_.name })
    if ($labels -contains 'needs-review') { Write-Output "REVIEW #${Pr}: waits for the owner (needs-review)"; exit 4 }
    if ($labels -contains 'ai-review') { Write-Output "REVIEW #${Pr}: labelled ai-review; the pr-reviewer merges it"; exit 4 }
    $hits = Get-SensitivePaths $paths
    if ($hits.Count -gt 0) {
        & gh pr edit $Pr --add-label ai-review | Out-Null
        Write-Output "REVIEW #${Pr}: touches sensitive paths, labelled ai-review: $($hits -join ', ')"
        exit 4
    }
}

# The owner-only list and the first-pass policy are also read from origin/main: a stale copy could
# miss a rule the owner has just added. Exits when the fetch fails or a rule stops this PR.
function Assert-OwnerRules {
    # Retried: when two worktrees fetch at the same moment, git fails one of them.
    $root = Get-ProjectRoot
    foreach ($try in 1..3) {
        Invoke-Quiet { git -C $root fetch --quiet origin main } | Out-Null
        $fetched = $LASTEXITCODE -eq 0
        if ($fetched) { break }
        if ($try -lt 3) { Start-Sleep -Seconds 5 }
    }
    if (-not $fetched) { Write-Output "ERROR #${Pr}: git fetch origin main failed 3 times; not merged"; exit 1 }
    $ownerHits = @(Get-OwnerOnlyPaths $paths)
    if ($ownerHits.Count -eq 0) { return }
    if (-not $Reviewed) {   # exit 7 means "approved": nobody has reviewed this one yet
        & gh pr edit $Pr --add-label ai-review | Out-Null
        Write-Output "REVIEW #${Pr}: touches owner-only paths, labelled ai-review: $($ownerHits -join ', ')"
        exit 4
    }
    Invoke-Quiet { gh pr edit $Pr --remove-label ai-review --add-label needs-review } | Out-Null
    $labelNote = if ($LASTEXITCODE -eq 0) { 'labelled needs-review' } else { 'WARN: could not add needs-review' }
    Write-Output "OWNER #${Pr}: only the owner may merge this, ${labelNote}: $($ownerHits -join ', ')"
    exit 7
}
Assert-OwnerRules

if ($p.mergeable -eq 'CONFLICTING') { Write-Output "CONFLICT #${Pr}: conflicts with main"; exit 6 }

# --- first pass by a second model family, in parallel with CI (routine PRs only) ---
$fp = $null
if (-not $Reviewed) {
    $fpOut = [IO.Path]::Combine([IO.Path]::GetTempPath(), "$($Project.id)-firstpass-$Pr-$([guid]::NewGuid().ToString('N').Substring(0,8)).txt")
    $fpArgs = "-NoProfile -File `"$(Join-Path $PSScriptRoot 'hydrogen-review.ps1')`" -Pr $Pr"
    $fp = Start-Process -FilePath 'powershell.exe' -ArgumentList $fpArgs -RedirectStandardOutput $fpOut `
        -RedirectStandardError "$fpOut.err" -NoNewWindow -PassThru
    $null = $fp.Handle
}
function Stop-FirstPass {
    # try/catch: under 'Stop', PowerShell 5.1 turns taskkill's stderr (process already gone) into a
    # terminating error, which would turn exit 5 into exit 1.
    if ($fp -and -not $fp.HasExited) { try { & taskkill /T /F /PID $fp.Id 2>$null | Out-Null } catch { } }
    if ($fp) { Remove-Item -LiteralPath $fpOut, "$fpOut.err" -ErrorAction SilentlyContinue }
}

# --- wait for required checks, quietly ---
$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
$start = Get-Date
$rerun = $false; $rerunTried = $false
while ($true) {
    $json = Invoke-Quiet { gh pr checks $Pr --required --json name,bucket,link }
    $checks = @()
    if ($json) { try { $checks = @($json | ConvertFrom-GhJson) } catch { $checks = @() } }
    $pending = @($checks | Where-Object { $_.bucket -eq 'pending' })
    $failed = @($checks | Where-Object { $_.bucket -eq 'fail' -or $_.bucket -eq 'cancel' })

    if ($checks.Count -gt 0 -and $pending.Count -eq 0) {
        if ($failed.Count -eq 0) { break }
        # project.json ciRetryJob: a -like pattern for the one check that may be re-run once (flaky
        # tests). Use * for non-ASCII characters: this file has no BOM, so PowerShell 5.1 misreads them.
        $retryJob = [string]$Project.ciRetryJob
        $ci = if ($retryJob) { $failed | Where-Object { $_.name -like $retryJob } | Select-Object -First 1 }
        if (-not $rerunTried -and $ci -and ($failed.Count -eq 1) -and ([string]$ci.link -match '/runs/(\d+)')) {
            $runId = $Matches[1]; Invoke-Quiet { gh run rerun $runId --failed } | Out-Null
            $rerunTried = $true; $rerun = ($LASTEXITCODE -eq 0)
            if (-not $rerun) { Write-Output "WARN: gh run rerun $runId failed (exit $LASTEXITCODE); not retried"; continue }
            Start-Sleep -Seconds 30
            continue
        }
        Write-Output "CI FAILED #${Pr}: $(($failed | ForEach-Object { $_.name }) -join ', ')$(if ($rerun) { ' (also after one re-run)' })"
        $runIds = @(foreach ($f in $failed) { if ([string]$f.link -match '/runs/(\d+)') { $Matches[1] } }) | Select-Object -Unique
        foreach ($id in $runIds) { Write-Output "  full log: gh run view $id --log-failed" }
        Stop-FirstPass
        # Digest (key log lines + Hydrogen's cause/fix leads), so the agent need not read the full log.
        # Best effort: it never changes the exit code.
        if ($runIds) {
            $ErrorActionPreference = 'Continue'
            try {
                [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)   # ci-digest writes UTF-8
                $digest =& powershell -NoProfile -File (Join-Path $PSScriptRoot 'ci-digest.ps1') -Pr $Pr -Run ($runIds -join ',') 2>$null
                if ($digest) { Write-Output ''; $digest | ForEach-Object { Write-Output $_ } }
            } catch { }
        }
        exit 5
    }
    if ($checks.Count -eq 0 -and ((Get-Date) - $start).TotalMinutes -gt 5) {
        Write-Output "CI FAILED #${Pr}: no required checks reported after 5 minutes"; Stop-FirstPass; exit 5
    }
    if ((Get-Date) -gt $deadline) { Write-Output "CI FAILED #${Pr}: checks still pending after $TimeoutMinutes minutes"; Stop-FirstPass; exit 5 }
    Start-Sleep -Seconds 20
}

# --- first-pass result: a finding stops the merge and sends the PR to the pr-reviewer ---
$fpNote = ''
$fpDone = $true
if ($fp) {
    if (-not $fp.WaitForExit(35 * 60 * 1000)) { Stop-FirstPass; $fpNote = 'first pass timed out' }
    $fpLine = if (Test-Path -LiteralPath $fpOut) { ((Get-Content -LiteralPath $fpOut) -join ' ').Trim() } else { '' }
    Remove-Item -LiteralPath $fpOut, "$fpOut.err" -ErrorAction SilentlyContinue
    if (-not $fpNote) {
        if ($fp.ExitCode -eq 3) {
            & gh pr edit $Pr --add-label ai-review | Out-Null
            Write-Output "REVIEW #${Pr}: the first-pass review found possible problems (PR comment), labelled ai-review"
            exit 4
        }
        $fpNote = if ($fpLine) { $fpLine } else { "first pass exit $($fp.ExitCode)" }
    }
    # The exit code alone is not proof: a result also needs its own line.
    $fpDone = ($fp.HasExited -and (($fp.ExitCode -eq 0 -and $fpLine -match '^HYDROGEN #\d+: CLEAN') -or
            ($fp.ExitCode -eq 8 -and $fpLine -match '^HYDROGEN #\d+: skipped')))
}

# --- the owner's rules again: they may have changed on main during the wait ---
Assert-OwnerRules
if ($fp) {
    if (-not $fpDone -and (Get-FirstPassUnavailable) -eq 'review') {
        & gh pr edit $Pr --add-label ai-review | Out-Null
        Write-Output "REVIEW #${Pr}: no first-pass result and review.firstPassUnavailable is review, labelled ai-review: $fpNote"
        exit 4
    }
}

# --- merge (no --admin: the ruleset's required checks are green now) ---
$old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$err = & gh pr merge $Pr --squash --match-head-commit $checked 2>&1 | ForEach-Object { [string]$_ }
$ErrorActionPreference = $old
if ($LASTEXITCODE -ne 0) {
    $p = View
    if ($p.state -eq 'MERGED') { Write-Output "MERGED #$Pr ($($p.url))"; exit 0 }
    if ([string]$p.headRefOid -ne $checked) { Write-Output "MOVED #${Pr}: the head is now $($p.headRefOid), checked $checked; not merged"; exit 8 }
    if ($p.mergeable -eq 'CONFLICTING') { Write-Output "CONFLICT #${Pr}: main moved and the PR now conflicts"; exit 6 }
    Write-Output "ERROR #${Pr}: merge failed: $(($err | Out-String).Trim())"
    exit 1
}
# Best effort after a successful merge: under 'Stop', PowerShell 5.1 turns gh's stderr (the branch
# is usually auto-deleted already: HTTP 404) into a terminating error, which made a merged PR exit 1.
$ErrorActionPreference = 'Continue'
try { & gh api -X DELETE "repos/{owner}/{repo}/git/refs/heads/$($p.headRefName)" 2>$null | Out-Null } catch { }
# One call per label: gh fails the whole edit when the repository has no label of that name.
if ($Reviewed) { foreach ($label in 'ai-review', 'needs-review') { try { & gh pr edit $Pr --remove-label $label 2>$null | Out-Null } catch { } } }
Write-Output "MERGED #$Pr ($($p.url))$(if ($rerun) { ' after one CI re-run' })$(if ($fpNote) { "; $fpNote" })"
exit 0
