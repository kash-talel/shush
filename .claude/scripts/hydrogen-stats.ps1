# Scorecard for the Gemini first pass (hydrogen-review.ps1) and the decision it feeds:
# may the pr-reviewer's `/code-review high` drop to `medium`?
#
# All data lives on GitHub, posted by maintainers' accounts only (the repo is public):
#   <!-- hydrogen-review head=<sha> result=clean|findings -->      first-pass comment (hydrogen-review.ps1)
#   <!-- review-score v1 level=high|medium confirmed=.. cr=.. hy=.. own=.. cr_only=.. cr_only_mh=.. hy_only=..
#        hy_leads=.. hy_rejected=.. hy_missed_high=.. -->              pr-reviewer comment (pr-reviewer.md Step 5)
#   "Introduced by #<PR>" in an issue body                          a bug traced back to an earlier PR
#   <!-- brief-score v1 result=used|partly|misleading|unavailable|skipped --> in a PR body  worker's rating
#        of its hydrogen-brief.ps1 pre-brief (display only, not part of the decision)
#
# Decision rule, fixed in advance (2026-11-26) so it cannot drift with the data:
#   DROP to medium only if ALL hold:
#     1. at least 15 reviewed PRs carry a review-score, with at least 20 confirmed defects in total;
#     2. there are 15 reviews that ran `/code-review high` (level=high; a score without level=
#        does not count), and in the last 15 of them it found no medium/high defect that neither
#        the first pass nor the reviewer's own checks found (sum of cr_only_mh = 0);
#     3. no severity:high/critical bug was ever traced ("Introduced by") to a PR the first pass
#        called clean and that merged without an Opus review;
#     4. in the last 15 reviews of any level, the first pass missed no high-severity defect
#        (sum of hy_missed_high = 0);
#     5. the first pass posted a result on every one of those last 15 reviews (a failing or
#        unavailable first pass means KEEP), and no score has an unknown level=.
#   Scores with level=none (no /code-review ran) are left out of every rule.
#   Otherwise KEEP high. The rule is re-evaluated on every review (review-level.ps1), so one
#   counter-example switches back to high on the next review with no one acting. After a drop,
#   review-level.ps1 still runs 1 in 4 eligible reviews at high, so rule 2 keeps being measured.
#   High-risk work (Policy.ps1 Get-HighRiskReason) is never reviewed below high, whatever this says.
#
# Usage:  powershell -NoProfile -File .claude/scripts/hydrogen-stats.ps1 [-Window 15] [-Decision]
#         -Decision: print only `DROP` or `KEEP: <why>` (review-level.ps1 uses it).

param([int]$Window = 15, [switch]$Decision)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Policy.ps1')
$trusted = @('OWNER', 'MEMBER', 'COLLABORATOR')

function PrOf([string]$url) { if ($url -match '/(?:issues|pull)/(\d+)$') { [int]$Matches[1] } }

$comments = @(& gh api 'repos/{owner}/{repo}/issues/comments?per_page=100&sort=created&direction=asc' --paginate `
    --jq '.[] | select(.body | test(\"<!-- (hydrogen-review|review-score) |^.?## AI review\")) | {u: .issue_url, a: .author_association, b: .body, t: .created_at} | @json' |
    Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $trusted -contains [string]$_.a })
if ($LASTEXITCODE -ne 0) { throw 'cannot read PR comments' }
# PRs an Opus pr-reviewer looked at, with or without a score (older reviews have none).
$opus = @{}
foreach ($c in $comments) { if ($c.b -match '^.?## AI review') { $opus[(PrOf $c.u)] = $true } }

# --- first pass: last result per PR ---
$fp = @{}
foreach ($c in $comments) {
    if ($c.b -match '<!-- hydrogen-review head=\w+ result=(clean|findings) -->') { $fp[(PrOf $c.u)] = $Matches[1] }
}
# --- reviewer scores: last score per PR, in time order ---
$LevelSince = [datetimeoffset]'2026-11-26T18:22:00Z'
$scores = [ordered]@{}
foreach ($c in $comments) {
    if ($c.b -match '<!-- review-score v1 ([^>]*?)\s*-->') {
        $row = @{ pr = (PrOf $c.u) }
        foreach ($kv in ($Matches[1] -split '\s+')) {
            $k, $v = $kv -split '=', 2
            if ($k -eq 'level') { $row.lv = ([string]$v).ToLowerInvariant() } elseif ($v -match '^\d+$') { $row[$k] = [int]$v }
        }
        # No level=: 'legacy' only before the reviewer was told to write it (never counted as high).
        # After that it is a mistake, shown as an unknown level, which keeps the decision at KEEP.
        if (-not $row.ContainsKey('lv')) { $row.lv = if ([datetimeoffset]$c.t -lt $LevelSince) { 'legacy' } else { 'missing' } }
        $scores.Remove([string]$row.pr)   # re-add, so a later score moves the PR to its latest position
        $scores[[string]$row.pr] = $row
    }
}
# level=none (no /code-review ran) never counts toward a downgrade: it is left out of every rule.
$rows = @($scores.Values | Where-Object { $_.lv -ne 'none' })
$odd = @($rows | Where-Object { @('high', 'medium', 'legacy') -notcontains $_.lv })
function Sum($set, [string]$k) { $s = 0; foreach ($r in $set) { if ($r.ContainsKey($k)) { $s += $r[$k] } }; $s }

# --- escapes: bugs traced to a PR that merged on a clean first pass without an Opus review ---
$escapes = @()
$traced = @(& gh issue list --state all --limit 500 --search 'Introduced in:body' --json number,title,body,labels |
    ConvertFrom-GhJson)
if ($LASTEXITCODE -ne 0) { throw 'cannot search issues' }
foreach ($i in $traced) {
    foreach ($m in [regex]::Matches([string]$i.body, 'Introduced by #(\d+)')) {
        $src = [int]$m.Groups[1].Value
        if ($fp[$src] -eq 'clean' -and -not $opus[$src]) {
            $sev = @($i.labels | ForEach-Object { $_.name } | Where-Object { $_ -like 'severity:*' }) -join ','
            $escapes += [pscustomobject]@{ issue = $i.number; pr = $src; sev = $sev }
        }
    }
}

# --- scorecard ---
$all = $rows
$last = @($rows | Select-Object -Last $Window)
$lastHigh = @($rows | Where-Object { $_.lv -eq 'high' } | Select-Object -Last $Window)
$noFp = @($last | Where-Object { -not $fp.ContainsKey([int]$_.pr) })
$D = Sum $all 'confirmed'; $H = Sum $all 'hy'; $L = Sum $all 'hy_leads'; $J = Sum $all 'hy_rejected'
$crMh = Sum $lastHigh 'cr_only_mh'; $hyMissHigh = Sum $last 'hy_missed_high'
$highEsc = @($escapes | Where-Object { $_.sev -match 'high|critical' })

$why = @()
if ($all.Count -lt 15 -or $D -lt 20) { $why += "need >= 15 scored PRs and >= 20 defects (have $($all.Count), $D)" }
if ($lastHigh.Count -lt [Math]::Min($Window, 15)) { $why += "need $([Math]::Min($Window, 15)) reviews at high in the window (have $($lastHigh.Count))" }
if ($crMh -gt 0) { $why += "/code-review high found $crMh medium/high defect(s) nobody else did in its last $($lastHigh.Count) runs" }
if ($highEsc.Count -gt 0) { $why += "$($highEsc.Count) high/critical bug(s) escaped a clean first pass" }
if ($noFp.Count -gt 0) { $why += "the first pass posted no result on $($noFp.Count) of the last $($last.Count) reviews (failing or unavailable)" }
if ($odd.Count -gt 0) { $why += "$($odd.Count) score(s) with a missing or unknown level= (PR $(@($odd | ForEach-Object { "#$($_.pr)" }) -join ', '))" }
if ($hyMissHigh -gt 0) { $why += "the first pass missed $hyMissHigh high-severity defect(s) in the last $($last.Count) reviews" }
$verdict = if ($why.Count -eq 0) { 'DROP' } else { "KEEP: $($why -join '; ')" }
if ($Decision) { Write-Output $verdict; exit 0 }

$pct = { param($a, $b) if ($b -gt 0) { '{0:P0}' -f ($a / $b) } else { 'n/a' } }
$routine = @($fp.Keys | Where-Object { -not $opus[$_] })
Write-Output "First pass ran on $($fp.Count) PRs: $(@($fp.Values | Where-Object { $_ -eq 'clean' }).Count) clean, $(@($fp.Values | Where-Object { $_ -eq 'findings' }).Count) with findings; $($routine.Count) without an Opus review."
Write-Output "Opus-reviewed PRs with a score: $($all.Count) ($(@($rows | Where-Object { $_.lv -eq 'medium' }).Count) at medium); confirmed defects: $D"
Write-Output "  Hydrogen recall (share of confirmed defects it reported): $(& $pct $H $D)   precision (leads not rejected): $(& $pct ($L - $J) $L) of $L leads"
Write-Output "  found only by /code-review: $(Sum $all 'cr_only') (medium/high: $(Sum $all 'cr_only_mh')); only by Hydrogen: $(Sum $all 'hy_only'); high defects Hydrogen missed: $(Sum $all 'hy_missed_high')"
Write-Output "  last $($lastHigh.Count) reviews at high: /code-review-only medium/high defects: $crMh"
Write-Output "Escapes after a clean first pass (no Opus review): $($escapes.Count)$(if ($escapes.Count) { ': ' + (($escapes | ForEach-Object { "#$($_.issue) from PR #$($_.pr) [$($_.sev)]" }) -join '; ') })"
# Worker pre-briefs (hydrogen-brief.ps1), rated by the worker in its PR body (issue-worker.md Step 4).
# Display only: they never feed the decision.
# No double quotes inside the jq program (Policy.ps1 Get-PrFiles): filter in PowerShell instead.
# Best effort under 'Continue': with 'Stop', a gh stderr line (rate limit, network) would end the
# script here in PowerShell 5.1 and the DECISION line below would never print.
$briefs = $null
$ErrorActionPreference = 'Continue'
try {
    $briefs = @(& gh api 'repos/{owner}/{repo}/pulls?state=all&per_page=100' --paginate --jq '.[] | {a: .author_association, b: .body} | @json' 2>$null |
        Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json } |
        Where-Object { ($trusted -contains [string]$_.a) -and ([string]$_.b -match '<!-- brief-score v1 result=([a-z]+) -->') } |
        ForEach-Object { $Matches[1] })
}
catch { $briefs = $null }
$ErrorActionPreference = 'Stop'
if ($null -eq $briefs) { Write-Output 'Pre-briefs rated by workers: unavailable (cannot list PRs)' }
elseif ($briefs.Count -gt 0) {
    $bc = { param($r) @($briefs | Where-Object { $_ -eq $r }).Count }
    Write-Output "Pre-briefs rated by workers: $($briefs.Count) (used $(& $bc 'used'), partly $(& $bc 'partly'), misleading $(& $bc 'misleading'), unavailable $(& $bc 'unavailable'), skipped $(& $bc 'skipped'))"
}
else { Write-Output 'Pre-briefs rated by workers: none yet' }
if ($verdict -eq 'DROP') { Write-Output 'DECISION: DROP: eligible (not high-risk) reviews may run /code-review medium; review-level.ps1 applies it, with 1-in-4 spot checks at high.' }
else { Write-Output "DECISION: $verdict" }
