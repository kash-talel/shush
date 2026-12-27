# Pre-brief for an issue worker, written by Gemini 4 Hydrogen (agy CLI) from a read-only snapshot
# of origin/main (Hydrogen.ps1 confines it). It points the Claude worker at the code, specs, tests
# and risks, so the worker spends fewer tokens exploring. The output is LEADS from another model:
# the worker checks every pointer against the code and never cites the brief as fact. In replay
# tests (2026-11-26) the core fix was right 3 of 3 times, but it missed compatibility and fallbacks.
#
# The brief is cached in the shared git folder (<git-common-dir>/<project-id>-hydrogen/), so a retry or a
# second worktree reuses it while the issue is unchanged (same updated_at, under 3 days old). It is
# never posted on GitHub: issue-brief.ps1 shows maintainers' comments as trusted, and this text can
# be shaped by an untrusted issue body.
#
# Usage:  powershell -NoProfile -File .claude/scripts/hydrogen-brief.ps1 -Number <issue> [-TimeoutMinutes 6] [-Refresh] [-Prefetch]
# Exit:   0 brief printed   7 unavailable (one line saying why; carry on without it)
# -Prefetch (the /issue dispatcher): fill the cache but print only one fixed line, "...: ready" or
# "...: unavailable (<code>)" with code limit, timeout, withheld or error, never the brief or a reason
# that could carry model text. The dispatcher runs
# with every tool on the owner's checkout, so text shaped by an issue body must not reach it; the
# worker then gets the brief from the cache in seconds.
# Run it in the foreground with a 10-minute tool timeout: it takes about 2-4 minutes when not cached.

param(
    [Parameter(Mandatory = $true)][int]$Number,
    [int]$TimeoutMinutes = 6,   # leaves room for fetch + snapshot inside the caller's 10-minute tool timeout
    [string]$Model = '',   # default: project.json models.brief
    [switch]$Refresh,   # ignore a cached brief
    [switch]$Prefetch   # fill the cache, print only "ready" / "unavailable" (see above)
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Hydrogen.ps1')
if (-not $Model) { $Model = [string]$Project.models.brief }
[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)   # gh and issue-brief speak UTF-8
$utf8 = New-Object Text.UTF8Encoding($false)
function Out-Unavailable([string]$why) {
    if ($Prefetch) {
        # Only these fixed words leave: $why can hold text from agy, so it is matched from its start.
        $code = switch -Regex ($why) {
            '^agy limit reached' { 'limit'; break }
            '^no answer within ' { 'timeout'; break }
            '^answer held back ' { 'withheld'; break }
            default { 'error' }
        }
        Write-Output "HYDROGEN BRIEF #${Number}: unavailable ($code)"; exit 7
    }
    Write-Output "HYDROGEN BRIEF #${Number}: unavailable: $why. Carry on without it."; exit 7
}
trap { Out-Unavailable $_.Exception.Message }
function Out-Ready { Write-Output "HYDROGEN BRIEF #${Number}: ready"; exit 0 }
$lead = 'Leads from another model family (Gemini), not verified. Check each pointer against the code before relying on it; it often misses compatibility and edge cases, so do your own check of those.'

$issue = (& gh api "repos/{owner}/{repo}/issues/$Number") | ConvertFrom-Json
if ($issue.pull_request) { Out-Unavailable "#$Number is a pull request" }
$updated = [string]$issue.updated_at

# --- cache, shared by every worktree of this clone ---
$common = (& git -C $PSScriptRoot rev-parse --path-format=absolute --git-common-dir).Trim()
$cacheDir = Join-Path $common "$($Project.id)-hydrogen"
$cache = Join-Path $cacheDir "brief-$Number.md"
if (-not $Refresh -and (Test-Path -LiteralPath $cache)) {
    $c = [IO.File]::ReadAllText($cache)
    $fresh = (Get-Item -LiteralPath $cache).LastWriteTime -gt (Get-Date).AddDays(-3)
    if ($fresh -and $c -match "^<!-- hydrogen-brief issue=$Number updated=(\S+) head=(\w+) -->\r?\n" -and $Matches[1] -eq $updated) {
        $head = $Matches[2]
        if ($Prefetch) { Out-Ready }
        $now = (& git -C $PSScriptRoot rev-parse --verify --quiet origin/main)
        $moved = if ($now -and ([string]$now).Trim() -ne $head) { ' Main has moved since this brief: line numbers may be off.' } else { '' }
        Write-Output "HYDROGEN BRIEF #$Number ($Model, main $($head.Substring(0,9)), cached).$moved $lead"
        Write-Output ''
        Write-Output ($c.Substring($c.IndexOf("`n") + 1))
        exit 0
    }
}

Remove-StaleHydrogenWork
if (-not (Get-Command agy -ErrorAction SilentlyContinue)) { Out-Unavailable 'agy is not on PATH' }
if ($limit = Get-AgyLimit) { Out-Unavailable $limit }

$repo = (& git -C $PSScriptRoot rev-parse --show-toplevel).Trim()
$work = $null
try {
    $ErrorActionPreference = 'Continue'   # git/gh write progress to stderr
    & git -C $repo fetch --quiet origin main 2>$null
    $oid = (& git -C $repo rev-parse origin/main).Trim()
    try { $work = New-HydrogenSnapshot -Tag "brief$Number" -Oid $oid } catch { Out-Unavailable $_.Exception.Message }

    $brief = (& powershell -NoProfile -File (Join-Path $PSScriptRoot 'issue-brief.ps1') -Number $Number) -join "`n"
    if (-not $brief) { Out-Unavailable 'cannot read the issue' }
    $task = (Read-ProjectTemplate 'hydrogen-brief.md') + "`n`nISSUE:`n$brief`n"
    [IO.File]::WriteAllText((Join-Path $work 'repo\BRIEF_TASK.md'), $task, $utf8)

    $prompt = 'Read BRIEF_TASK.md in the current directory (it is not part of the repository) and do exactly what it says. Do not edit any file.'
    $run = Invoke-HydrogenAgent -Work $work -Prompt $prompt -Model $Model -TimeoutMinutes $TimeoutMinutes
    if (-not $run.Response) { Out-Unavailable $run.Error }
    $safe = Protect-HydrogenAnswer -Work $work -Text $run.Response
    if (-not $safe.Text) { Out-Unavailable $safe.Error }
    $text = $safe.Text.Trim()
    if ($text -notmatch '(?m)^\W*WHERE\W*:') { Out-Unavailable 'the answer has no WHERE line' }
    if ($text.Length -gt 6000) { $text = $text.Substring(0, 6000) + "`n(truncated)" }

    New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null
    [IO.File]::WriteAllText($cache, "<!-- hydrogen-brief issue=$Number updated=$updated head=$oid -->`n$text`n", $utf8)
    if ($Prefetch) { Out-Ready }
    Write-Output "HYDROGEN BRIEF #$Number ($Model, main $($oid.Substring(0,9))). $lead"
    Write-Output ''
    Write-Output $text
    exit 0
}
finally {
    if ($work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
