# First-pass PR review by Gemini 4 Hydrogen (agy CLI), a second model family next to Claude.
#
# Hydrogen reviews a read-only snapshot of the PR head (no .git, sandboxed agy in plan mode) and
# posts its result as a PR comment. It is a source of LEADS only: its verdict and severities are
# never used to merge anything. A finding can only ADD review (merge-pr.ps1 labels the PR
# ai-review); a clean result or an error never removes review.
# Replay tests (2026-11-26): caught 3 of 3 seeded bugs with no false alarms on a clean PR, but only
# about 1 in 5 of the real problems Opus later fixed (it misses compatibility and tool defaults).
#
# Confinement, snapshot and answer scrubbing live in Hydrogen.ps1 (#280). Before posting, the answer
# is scanned for secret-like strings and local paths; a hit withholds the comment (exit 7).
#
# Usage:  powershell -NoProfile -File .claude/scripts/hydrogen-review.ps1 -Pr <number> [-TimeoutMinutes 25]
# Exit:   0 no findings   3 findings (posted on the PR)   7 unavailable (agy missing, timeout, bad output)
#         8 skipped (Markdown-only PR)
# A result for the same PR head is reused, not re-run (merge-pr.ps1 and the pr-reviewer both call this).
# Output: a few lines; with -Print also the findings text. -NoComment: test run, posts nothing.

param(
    [Parameter(Mandatory = $true)][int]$Pr,
    [int]$TimeoutMinutes = 25,
    [string]$Model = '',   # default: project.json models.review
    [switch]$Print,
    [switch]$NoComment   # testing: post nothing, ignore earlier results
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Policy.ps1')
. (Join-Path $PSScriptRoot 'Hydrogen.ps1')
if (-not $Model) { $Model = [string]$Project.models.review }
[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)   # gh and issue-brief speak UTF-8
$Marker = 'hydrogen-review'
$trusted = @('OWNER', 'MEMBER', 'COLLABORATOR')   # only their marker comments count (public repo)

function Out-Result([int]$code, [string]$line, [string]$text) {
    Write-Output $line
    if ($Print -and $text) { Write-Output ''; Write-Output $text }
    exit $code
}
# Any unexpected error (gh down, bad JSON) means "unavailable", never a finding or a clean result.
trap { Write-Output "HYDROGEN #${Pr}: unavailable: $($_.Exception.Message)"; exit 7 }

# Snapshots left behind by a killed run (merge-pr stops this script with taskkill when CI fails).
Remove-StaleHydrogenWork

$p = (& gh pr view $Pr --json number,title,headRefOid,closingIssuesReferences) | ConvertFrom-Json
if (-not $p.headRefOid) { Out-Result 7 "HYDROGEN #${Pr}: unavailable: cannot read the PR" '' }
$oid = [string]$p.headRefOid

# --- reuse a result for this exact head ---
$prior = if ($NoComment) { @() } else { @(& gh api "repos/{owner}/{repo}/issues/$Pr/comments" --paginate --jq '.[] | @json' |
    Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json } |
    Where-Object { ($trusted -contains [string]$_.author_association) -and ([string]$_.body).StartsWith("<!-- $Marker head=$oid ") }) }
if ($prior.Count -gt 0) {
    $b = [string]$prior[-1].body
    if ($b -match "^<!-- $Marker head=\w+ result=(\w+) -->") {
        $r = $Matches[1]
        if ($r -eq 'findings') { Out-Result 3 "HYDROGEN #${Pr}: FINDINGS (already posted for $($oid.Substring(0,9)))" $b }
        if ($r -eq 'clean') { Out-Result 0 "HYDROGEN #${Pr}: CLEAN (already checked $($oid.Substring(0,9)))" $b }
    }
}

$paths = Get-PrPaths $Pr
if ($paths.Count -gt 0 -and @($paths | Where-Object { $_ -notmatch '\.md$' }).Count -eq 0) {
    Out-Result 8 "HYDROGEN #${Pr}: skipped (Markdown only)" ''
}
if (-not (Get-Command agy -ErrorAction SilentlyContinue)) { Out-Result 7 "HYDROGEN #${Pr}: unavailable: agy is not on PATH" '' }
if ($limit = Get-AgyLimit) { Out-Result 7 "HYDROGEN #${Pr}: unavailable: $limit" '' }

# --- snapshot of the PR head, outside every worktree ---
$repo = (& git -C $PSScriptRoot rev-parse --show-toplevel).Trim()
$work = $null
$utf8 = New-Object Text.UTF8Encoding($false)
try {
    $ErrorActionPreference = 'Continue'   # git/gh write progress to stderr
    & git -C $repo fetch --quiet origin "pull/$Pr/head" 2>$null
    try { $work = New-HydrogenSnapshot -Tag $Pr -Oid $oid } catch { Out-Result 7 "HYDROGEN #${Pr}: unavailable: $($_.Exception.Message)" '' }
    $snap = Join-Path $work 'repo'

    $issueNo = $null
    $refs = @($p.closingIssuesReferences)
    if ($refs.Count -gt 0) { $issueNo = [int]$refs[0].number }
    elseif ([string]$p.title -match '#(\d+)') { $issueNo = [int]$Matches[1] }
    $brief = if ($issueNo) { (& powershell -NoProfile -File (Join-Path $PSScriptRoot 'issue-brief.ps1') -Number $issueNo) -join "`n" } else { '(no linked issue)' }
    $diff = (& gh pr diff $Pr) -join "`n"
    if (-not $diff) { Out-Result 7 "HYDROGEN #${Pr}: unavailable: empty diff" '' }

    $task = (Read-ProjectTemplate 'hydrogen-review.md') +
        "`n`nPULL REQUEST: #$Pr $($p.title)`n`nISSUE:`n$brief`n`nPULL REQUEST DIFF:`n$diff`n"
    [IO.File]::WriteAllText((Join-Path $snap 'REVIEW_TASK.md'), $task, $utf8)

    # --- run agy, bounded and confined (Hydrogen.ps1) ---
    $prompt = 'Read REVIEW_TASK.md in the current directory (it is not part of the repository) and do exactly what it says. Do not edit any file.'
    $run = Invoke-HydrogenAgent -Work $work -Prompt $prompt -Model $Model -TimeoutMinutes $TimeoutMinutes
    if (-not $run.Response) { Out-Result 7 "HYDROGEN #${Pr}: unavailable: $($run.Error)" '' }
    $safe = Protect-HydrogenAnswer -Work $work -Text $run.Response
    if (-not $safe.Text) { Out-Result 7 "HYDROGEN #${Pr}: unavailable: $($safe.Error)" '' }
    $resp = $safe.Text
    $m = [regex]::Match($resp, '(?ms)^\W*FINDINGS\W*:?\s*(.*?)(?=^\W*CHECKED\W*:|\z)')
    if (-not $m.Success) { Out-Result 7 "HYDROGEN #${Pr}: unavailable: answer has no FINDINGS line" $resp }
    # Clean only when the whole FINDINGS value is "none" (markdown allowed); anything more is a finding.
    $clean = $m.Groups[1].Value.Trim() -match '^\W*(none|no findings)\W*$'
    $result = if ($clean) { 'clean' } else { 'findings' }
    if ($resp.Length -gt 60000) { $resp = $resp.Substring(0, 60000) + "`n`n(truncated)" }

    $what = if ($clean) { 'No findings.' } else {
        'These are leads from a second model family, not verdicts. The PR goes to the Opus pr-reviewer, which confirms or rejects each one against the code.' }
    $body = Write-BodyFile ("<!-- $Marker head=$oid result=$result -->`n## First-pass review ($Model, automated)`n`n" +
        "Head ``$($oid.Substring(0,9))``. $what`n`n<details><summary>Hydrogen's answer</summary>`n`n$resp`n`n</details>`n")
    if (-not $NoComment) { & gh pr comment $Pr --body-file $body | Out-Null }
    Remove-Item $body -ErrorAction SilentlyContinue
    if ($clean) { Out-Result 0 "HYDROGEN #${Pr}: CLEAN ($($oid.Substring(0,9)))" $resp }
    Out-Result 3 "HYDROGEN #${Pr}: FINDINGS posted on the PR ($($oid.Substring(0,9)))" $resp
}
finally {
    if ($work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
