# The ONE place that decides how an issue is routed and whether a change needs review.
# Dot-source it; every other script and prompt points here instead of keeping its own copy.
#
#   Get-Route $issue        -> @{ model; runner; target; reason }   (from live labels + title)
#   Get-MergePolicy $issue  -> @{ merge = 'auto'|'review'; why }    (from live labels + title)
#   Get-PrFiles $pr         -> objects { path; previous; status } for every file, all pages,
#                              including the OLD path of a rename
#   Get-SensitivePaths $paths -> the paths that force review whatever the issue's labels say
#
# First-pass review (hydrogen-review.ps1): Gemini 4 Hydrogen reads every Claude PR. It can only
# ADD review (a finding labels a routine PR ai-review); its verdict and severities are never used.
#
# Nothing is stored: routing is a pure function of the issue, so a label added later (for
# example severity:critical) changes the route on the next run. To pin a route by hand, put a
# label on the issue:
#   route:opus       run on Claude Opus
#   route:claude     run on Claude Sonnet, never AGY (agy-gate.ps1 adds it after a rejection)
#   review-required  always merge through the pr-reviewer
# Parking labels (the selector skips these issues): blocked, agent-failed.

. (Join-Path $PSScriptRoot 'Project.ps1')   # $Project = <repo>/.claude/project.json

# All lists below come from project.json (review.*). The kit adds a floor a project cannot
# remove: the review gate itself, CI and the project config are always sensitive and high-risk,
# so a PR can never weaken the gate without the pr-reviewer seeing it at full depth.
$KitFloorSensitive = @('.github/', '.claude/', '.agents/', 'CLAUDE.md', 'AGENTS.md', 'GEMINI.md')
$KitFloorHighRisk = @('.github/', '.claude/scripts/', '.claude/agents/', '.claude/skills/issue/', '.claude/settings', '.claude/project.json', '.claude/project-rules.md', '.claude/kit.lock', '.claude/commands/')

function Join-Unique([object[]]$a, [object[]]$b) { return @(@($a) + @($b) | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique) }

$ReviewLabels = Join-Unique $Project.review.labels @('severity:critical', 'severity:high', 'review-required')

# Matched against EVERY part of the leading [A/B] tag, case-insensitive.
$ReviewTitleWords = @($Project.review.titleWords)

# A diff touching any of these goes to the pr-reviewer even when the issue looks routine.
# Prefixes end in '/'; anything else is an exact file or a file-name prefix.
# policy-selfcheck.ps1 (run by verify.ps1) asserts the project's must-be-sensitive samples match.
# review.ownerOnlyPrefixes: paths no agent may merge, not even after an APPROVE (merge-pr.ps1 exit 7).
# Once a project lists any, .claude/ and .github/ are included, or a PR could switch the rule off.
function Add-OwnerFloor([object[]]$list) { $l = Join-Unique $list @(); if ($l.Count) { return Join-Unique $l @('.claude/', '.github/') }; return @() }
$OwnerOnlyPrefixes = @(Add-OwnerFloor $Project.review.ownerOnlyPrefixes)
$SensitivePrefixes = Join-Unique (Join-Unique $Project.review.sensitivePrefixes $KitFloorSensitive) $OwnerOnlyPrefixes

$ParkLabels = @('blocked', 'agent-failed')

# issues.requireLabel: when set, issue-next.ps1 only picks issues carrying this label, so the owner
# decides what runs unattended. Agents never add it. Empty (the default) means every open issue.
$RequireLabel = [string]$Project.issues.requireLabel

# High-risk work: the pr-reviewer's /code-review never runs below `high` here, whatever the
# first-pass scorecard says (review-level.ps1). Good results on routine PRs say nothing about these.
$HighRiskLabels = Join-Unique $Project.review.highRiskLabels @('severity:critical', 'severity:high')
$HighRiskTitleWords = @($Project.review.highRiskTitleWords)
# The review gate itself is always here (a change to how review depth is decided is never
# reviewed at a depth it could have lowered).
$HighRiskPrefixes = Join-Unique $Project.review.highRiskPrefixes $KitFloorHighRisk

# Why the issues + PR paths are high-risk, or '' when they are not. Pass EVERY issue the PR is
# linked to: one high-risk issue makes the PR high-risk.
function Get-HighRiskReason($issues, [string[]]$paths) {
    foreach ($issue in @($issues)) {
        if (-not $issue) { continue }
        $hit = @(Get-LabelNames $issue | Where-Object { $HighRiskLabels -contains $_ })
        if ($hit.Count) { return "label $($hit -join ', ')" }
        if ([string]$issue.title -match '^\s*\[([^\]]+)\]') {
            foreach ($part in ($Matches[1] -split '/')) {
                $w = $part.Trim()
                if ($HighRiskTitleWords | Where-Object { $_ -ieq $w }) { return "title [$w]" }
            }
        }
    }
    foreach ($p in $paths) {
        $q = ([string]$p).Replace('\', '/').TrimStart('/')
        foreach ($h in $HighRiskPrefixes) { if ($q.StartsWith($h, [StringComparison]::OrdinalIgnoreCase)) { return "path $q" } }
    }
    return ''
}

# The pr-reviewer's /code-review level (review-level.ps1 gathers the inputs). `medium` only when
# ALL hold: not high-risk, the first pass posted a result for this PR head, the scorecard
# (hydrogen-stats.ps1 -Decision) says exactly DROP, and this PR is not a spot check (1 in 4,
# random). Everything else, including any input that is missing or unexpected, is `high`.
$ReviewSpotCheckOneIn = [Math]::Max(2, [int]$Project.review.spotCheckOneIn)
function Get-ReviewLevel([string]$risk, [bool]$firstPass, [string]$scorecard, [int]$roll) {
    if ($risk) { return "high (high-risk: $risk; never lowered)" }
    if (-not $firstPass) { return 'high (no first-pass result for this PR head)' }
    if ($scorecard -cne 'DROP') { return "high (scorecard $scorecard)" }
    if ($roll -eq 0) { return "high (spot check, 1 in $ReviewSpotCheckOneIn after a DROP)" }
    return 'medium (scorecard DROP; not high-risk; first pass ran)'
}

function Get-LabelNames($issue) { return @($issue.labels | ForEach-Object { [string]$_.name }) }

function Get-Route($issue) {
    $labels = Get-LabelNames $issue
    $title = [string]$issue.title
    $opus = @{ model = [string]$Project.models.high; runner = 'claude'; target = 'opus' }
    $sonnet = @{ model = [string]$Project.models.default; runner = 'claude'; target = 'sonnet' }

    if ($labels -contains 'route:opus') { return $opus + @{ reason = 'pinned by label route:opus' } }
    if ($labels -contains 'severity:critical') { return $opus + @{ reason = 'severity:critical' } }
    $high = $labels -contains 'severity:high'
    # review.opusLabels: domain labels that send severity:high work to Opus (e.g. crypto, sync).
    $opusHit = @($labels | Where-Object { @($Project.review.opusLabels) -contains $_ })
    if ($high -and $opusHit.Count) {
        return $opus + @{ reason = "severity:high $($opusHit -join '/')" }
    }
    if ($labels -contains 'route:claude') { return $sonnet + @{ reason = 'pinned by label route:claude' } }

    # AGY: explicitly docs or spec prose, no domain label, not high. agy-gate.ps1 still rejects any
    # non-doc path, so a misroute fails closed.
    $docsOnly = @('docs', 'documentation', 'spec-inconsistency', 'spec-review', 'enhancement', 'severity:low', 'severity:medium')
    $docsSignal = ($title -match '^\[(Docs?|Documentation|Spec)\]') -or
        ($labels -contains 'docs') -or ($labels -contains 'documentation') -or ($labels -contains 'spec-inconsistency')
    $domain = @($labels | Where-Object { $docsOnly -notcontains $_ -and $_ -ne $RequireLabel })
    if ($docsSignal -and $domain.Count -eq 0 -and -not $high) {
        return @{ model = [string]$Project.models.docs; runner = 'agy'; target = [string]$Project.models.docsTarget; reason = 'docs or spec prose only' }
    }
    return $sonnet + @{ reason = 'code, UI or tests' }
}

function Get-MergePolicy($issue) {
    $labels = Get-LabelNames $issue
    $hits = @($labels | Where-Object { $ReviewLabels -contains $_ })
    if ($hits.Count -gt 0) { return @{ merge = 'review'; why = 'label ' + ($hits -join ', ') } }
    if ([string]$issue.title -match '^\s*\[([^\]]+)\]') {
        foreach ($part in ($Matches[1] -split '/')) {
            $w = $part.Trim()
            if ($ReviewTitleWords | Where-Object { $_ -ieq $w }) { return @{ merge = 'review'; why = "title [$w]" } }
        }
    }
    return @{ merge = 'auto'; why = 'routine change (the diff is still path-checked before merge)' }
}

function Test-SensitivePath([string]$p) {
    $p = $p.Replace('\', '/').TrimStart('/')
    foreach ($s in $SensitivePrefixes) {
        if ($p.StartsWith($s, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Get-SensitivePaths([string[]]$paths) {
    return @($paths | Where-Object { $_ -and (Test-SensitivePath $_) } | Select-Object -Unique)
}

# project.json as it is on origin/main, or $null when it has none. Throws when it cannot be read.
function Get-MainProjectConfig {
    $rel = '.claude/project.json'
    $root = Get-ProjectRoot
    $found = Invoke-Quiet { git -C $root ls-tree --name-only origin/main -- $rel }
    if ($LASTEXITCODE -ne 0) { throw "cannot read $rel on origin/main" }
    if (-not $found) { return $null }
    $text = (Invoke-Quiet { git -C $root show "origin/main:$rel" }) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw "cannot read $rel on origin/main" }
    return $text | ConvertFrom-Json
}

# What merge-pr.ps1 does with a routine PR that got no first-pass result: 'merge' (CI alone, the
# default) or 'review' (label it for the pr-reviewer). Either the local project.json or the one on
# origin/main can ask for 'review', so a PR cannot switch it off for itself.
function Get-FirstPassUnavailable {
    if ([string]$Project.review.firstPassUnavailable -ne 'merge') { return 'review' }
    $main = Get-MainProjectConfig
    if ($main -and $main.review -and ($main.review.PSObject.Properties.Name -contains 'firstPassUnavailable') -and
        [string]$main.review.firstPassUnavailable -ne 'merge') { return 'review' }
    return 'merge'
}

# The paths only the owner may merge. Scripts run from the PR's own worktree, so the list on
# origin/main is added to the local one: a PR cannot drop an entry to merge itself.
# -LocalOnly (policy-selfcheck.ps1): the local list alone, so a dropped entry shows.
function Get-OwnerOnlyPaths([string[]]$paths, [switch]$LocalOnly) {
    $prefixes = $OwnerOnlyPrefixes
    $main = if (-not $LocalOnly) { Get-MainProjectConfig }
    if ($main) { $prefixes = Join-Unique $prefixes @(Add-OwnerFloor $main.review.ownerOnlyPrefixes) }
    return @($paths | Where-Object {
        $q = ([string]$_).Replace('\', '/').TrimStart('/')
        $q -and @($prefixes | Where-Object { $_ -and $q.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count
    } | Select-Object -Unique)
}

# All changed files of a PR via REST (paginated, so no 100-file cap). A rename lists both paths.
function Get-PrFiles($pr) {
    # No double quotes inside the jq program: PowerShell 5.1 splits native arguments on them.
    $rows = & gh api "repos/{owner}/{repo}/pulls/$pr/files" --paginate --jq '.[] | [.filename, .previous_filename, .status] | @tsv'
    if ($LASTEXITCODE -ne 0) { throw "cannot list files of PR $pr" }
    return @($rows | Where-Object { $_ } | ForEach-Object {
        $f = $_ -split "`t"
        [pscustomobject]@{ path = $f[0]; previous = $f[1]; status = $f[2] }
    })
}

# Every path a PR touches, old and new names of renames included.
function Get-PrPaths($pr) {
    return @(Get-PrFiles $pr | ForEach-Object { $_.path; if ($_.previous) { $_.previous } } | Select-Object -Unique)
}

# gh JSON -> array of objects. PowerShell 5.1's ConvertFrom-Json emits a JSON array as ONE
# pipeline object, so @(... | ConvertFrom-Json) would be a one-element array holding the array.
function ConvertFrom-GhJson { param([Parameter(ValueFromPipeline = $true)][string[]]$Text)
    begin { $buf = New-Object System.Text.StringBuilder }
    process { foreach ($t in $Text) { [void]$buf.AppendLine($t) } }
    end { $s = $buf.ToString().Trim(); if ($s) { ($s | ConvertFrom-Json) | ForEach-Object { $_ } } }
}

function Get-RepoOwner {
    $o = & gh repo view --json owner --jq '.owner.login'
    if ($LASTEXITCODE -ne 0 -or -not $o) { throw 'cannot read the repository owner' }
    return ([string]$o).Trim()
}

# gh --body with quotes breaks under Windows PowerShell 5.1; always go through a file.
function Write-BodyFile([string]$text) {
    $f = [IO.Path]::Combine([IO.Path]::GetTempPath(), "$($Project.id)-body-$([guid]::NewGuid().ToString('N')).md")
    [IO.File]::WriteAllText($f, $text, (New-Object Text.UTF8Encoding($false)))
    return $f
}
