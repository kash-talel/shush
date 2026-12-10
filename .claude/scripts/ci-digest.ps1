# Digest of a failed CI run, so a Claude agent reads ~60 lines instead of the whole failed log.
#
#  1. Key log lines, picked by pattern (no model involved, so always there and verbatim): rustc /
#     clippy errors with their location, rustfmt diffs, failed and panicking tests, svelte-check
#     and npm errors, and GitHub's ##[error] lines, grouped by job and step.
#  2. A cause and fix from Gemini 4 Hydrogen, which reads the full log next to a confined
#     read-only snapshot of the PR head (Hydrogen.ps1). These are leads, not verdicts; if
#     Hydrogen is unavailable the digest says so and part 1 still stands.
#
# merge-pr.ps1 prints this when the required CI checks fail (exit 5).
#
# Usage:  powershell -NoProfile -File .claude/scripts/ci-digest.ps1 -Pr <number> -Run <id>[,<id>]
#         [-TimeoutMinutes 10] [-NoHydrogen] [-MaxLines 60]
# Exit:   0 digest printed (with or without Hydrogen's part)   1 no log could be read

param(
    [Parameter(Mandatory = $true)][int]$Pr,
    [Parameter(Mandatory = $true)][string[]]$Run,
    [int]$TimeoutMinutes = 10,
    [string]$Model = '',   # default: project.json models.digest
    [int]$MaxLines = 60,
    [switch]$NoHydrogen
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Hydrogen.ps1')
if (-not $Model) { $Model = [string]$Project.models.digest }
[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)   # gh speaks UTF-8
$utf8 = New-Object Text.UTF8Encoding($false)
$runIds = @($Run | ForEach-Object { $_ -split '[,\s]+' } | Where-Object { $_ -match '^\d+$' } | Select-Object -Unique)   # -File passes "a,b" as one string
if ($runIds.Count -eq 0) { Write-Output "CI DIGEST #${Pr}: no run id given"; exit 1 }

# Lines worth showing, and how many lines after each one belong to it.
$keep = @(
    @{ rx = '^error(\[\w+\])?:'; after = 5 }                      # rustc / clippy (with --> location)
    @{ rx = '^warning: .*(denied|-D )'; after = 3 }
    @{ rx = '^Diff in '; after = 8 }                              # cargo fmt --check
    @{ rx = "^thread '.*' panicked at"; after = 4 }
    @{ rx = '^test .* \.\.\. FAILED$'; after = 0 }
    @{ rx = '^---- .* stdout ----$'; after = 6 }
    @{ rx = '^test result: FAILED'; after = 0 }
    @{ rx = '^error: (test failed|could not compile|process didn.t exit)'; after = 1 }
    @{ rx = 'svelte-check found [1-9]'; after = 0 }
    @{ rx = '^\S+\.(svelte|ts|js):\d+:\d+'; after = 2 }            # svelte-check / tsc locations
    @{ rx = '(?i)^\s*(Error|ERROR)\b[: ]'; after = 2 }
    @{ rx = '^npm (ERR!|error)'; after = 1 }
    # vitest's FAIL / multiplication-sign / ballot-x markers, written as char codes: this file has no
    # BOM, so PowerShell 5.1 would misread the literal characters and never match them.
    @{ rx = "^\s*(FAIL|$([char]0x00D7)|$([char]0x2717)) "; after = 3 }
    @{ rx = '^##\[error\]'; after = 0 }
)

$logs = @()
$excerpt = New-Object System.Collections.Generic.List[string]
foreach ($id in $runIds) {
    $ErrorActionPreference = 'Continue'
    $raw = @(& gh run view $id --log-failed 2>$null)
    $ErrorActionPreference = 'Stop'
    if ($raw.Count -eq 0) { $excerpt.Add("[run $id] no failed-step log available (still running, or expired)"); continue }
    $lines = foreach ($l in $raw) {
        # "<job>\t<step>\t<timestamp> <text>": keep job/step, drop the timestamp and colour codes.
        $parts = ([string]$l) -split "`t", 3
        if ($parts.Count -lt 3) { continue }
        $text = [regex]::Replace($parts[2], '^\d{4}-\d\d-\d\dT[\d:.]+Z ?', '')
        $text = [regex]::Replace($text, '\x1b\[[0-9;]*[A-Za-z]', '')
        [pscustomobject]@{ where = "$($parts[0]) / $($parts[1])"; text = $text }
    }
    $lines = @($lines)
    $logs += , @($id, $lines)
    $take = New-Object 'System.Collections.Generic.SortedSet[int]'
    for ($i = 0; $i -lt $lines.Count; $i++) {
        foreach ($k in $keep) {
            if ($lines[$i].text -match $k.rx) {
                for ($j = $i; $j -le [Math]::Min($i + $k.after, $lines.Count - 1); $j++) { [void]$take.Add($j) }
                break
            }
        }
    }
    $where = ''; $prev = -2; $seen = @{}
    foreach ($j in $take) {
        $t = $lines[$j].text.TrimEnd()
        if (-not $t.Trim()) { $prev = $j; continue }
        if ($t.Length -gt 220) { $t = $t.Substring(0, 220) + '...' }
        if ($seen.ContainsKey($t) -and $t -notmatch '^\s*\|') { $prev = $j; continue }   # repeated lines (keep source context bars)
        $seen[$t] = $true
        if ($lines[$j].where -ne $where) { $where = $lines[$j].where; $excerpt.Add("[run $id] $where") }
        elseif ($j -ne $prev + 1) { $excerpt.Add('  ...') }
        $excerpt.Add("  $t")
        $prev = $j
    }
    if ($take.Count -eq 0) {
        # Nothing matched: show the end of the log, where the failure usually is.
        $excerpt.Add("[run $id] no known error pattern; last lines of the failed steps:")
        foreach ($x in ($lines | Select-Object -Last 15)) { $excerpt.Add("  $($x.text.TrimEnd())") }
    }
}
if ($logs.Count -eq 0) {
    Write-Output "CI DIGEST #${Pr}: no failed-step log could be read. Try: gh run view $($runIds[0]) --log-failed"
    exit 1
}

Write-Output "CI DIGEST #${Pr} (runs $($runIds -join ', ')). Key log lines, verbatim:"
$shown = @($excerpt | Select-Object -First $MaxLines)
$shown | ForEach-Object { Write-Output $_ }
if ($excerpt.Count -gt $MaxLines) { Write-Output "  ($($excerpt.Count - $MaxLines) more line(s): gh run view <id> --log-failed)" }

if ($NoHydrogen) { exit 0 }

# --- Hydrogen: cause and fix, from the full log next to the PR head ---
function Out-NoHydrogen([string]$why) { Write-Output ''; Write-Output "HYDROGEN: unavailable ($why). Work from the log lines above."; exit 0 }
Remove-StaleHydrogenWork
if (-not (Get-Command agy -ErrorAction SilentlyContinue)) { Out-NoHydrogen 'agy is not on PATH' }
if ($limit = Get-AgyLimit) { Out-NoHydrogen $limit }
$work = $null
try {
    $ErrorActionPreference = 'Continue'   # git/gh write progress to stderr
    $p = (& gh pr view $Pr --json title,headRefOid) | ConvertFrom-Json
    if (-not $p.headRefOid) { Out-NoHydrogen 'cannot read the PR' }
    $repo = (& git -C $PSScriptRoot rev-parse --show-toplevel).Trim()
    & git -C $repo fetch --quiet origin "pull/$Pr/head" 2>$null
    try { $work = New-HydrogenSnapshot -Tag "ci$Pr" -Oid ([string]$p.headRefOid) } catch { Out-NoHydrogen $_.Exception.Message }

    $sb = New-Object Text.StringBuilder
    foreach ($pair in $logs) {
        [void]$sb.AppendLine("===== run $($pair[0]) =====")
        $where = ''
        foreach ($x in $pair[1]) {
            if ($x.where -ne $where) { $where = $x.where; [void]$sb.AppendLine("----- $where -----") }
            [void]$sb.AppendLine($x.text)
        }
    }
    $log = $sb.ToString()
    if ($log.Length -gt 400000) { $log = "(log start cut; last 400000 characters)`n" + $log.Substring($log.Length - 400000) }
    [IO.File]::WriteAllText((Join-Path $work 'repo\CI_LOG.txt'), $log, $utf8)
    $diff = (& gh pr diff $Pr) -join "`n"
    if ($diff.Length -gt 200000) { $diff = $diff.Substring(0, 200000) + "`n(diff truncated)" }
    $task = (Read-ProjectTemplate 'ci-digest.md') +
        "`n`nPULL REQUEST: #$Pr $($p.title)`n`nPULL REQUEST DIFF:`n$diff`n"
    [IO.File]::WriteAllText((Join-Path $work 'repo\CI_TASK.md'), $task, $utf8)

    $prompt = 'Read CI_TASK.md in the current directory (it is not part of the repository) and do exactly what it says. Do not edit any file.'
    $r = Invoke-HydrogenAgent -Work $work -Prompt $prompt -Model $Model -TimeoutMinutes $TimeoutMinutes
    if (-not $r.Response) { Out-NoHydrogen $r.Error }
    # The CI runner's own profile (C:\Users\runneradmin) fills Windows CI logs and is no one's
    # secret; without this the local-path check below would hold back most answers that quote it.
    $r.Response = [regex]::Replace([string]$r.Response, '(?i)(?:\b[a-z]:)?[\\/]+users[\\/]+runneradmin(?=[\\/]|\b)', '<runner-home>')
    $safe = Protect-HydrogenAnswer -Work $work -Text $r.Response
    if (-not $safe.Text) { Out-NoHydrogen $safe.Error }
    $text = $safe.Text.Trim()
    if ($text -notmatch '(?m)^\W*CAUSE\W*:') { Out-NoHydrogen 'the answer has no CAUSE line' }
    if ($text.Length -gt 4000) { $text = $text.Substring(0, 4000) + "`n(truncated)" }
    Write-Output ''
    Write-Output "HYDROGEN ($Model; leads, not verified: check each against the code and the log lines above):"
    Write-Output $text
    exit 0
}
finally {
    if ($work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
