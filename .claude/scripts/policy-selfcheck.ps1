# Asserts Get-SensitivePaths still flags known security-relevant files (catches a change to
# Policy.ps1 or project.json that drops an entry) and does not flag plain code. Exit 0 ok, 1 on any miss.
#
# project.json:
#   "selfcheck": {
#     "mustBeSensitive": [ one sample path per review.sensitivePrefixes entry ],
#     "mustBeRoutine":   [ paths that must stay routine, e.g. a file left out by a recorded decision ],
#     "mustBeOwnerOnly": [ sample paths only the owner may merge (this checkout's
#                          review.ownerOnlyPrefixes, so a PR that drops an entry fails here) ],
#     "coverage": [ { "dir": "<source dir>", "filter": "*.<ext>", "routine": ["<file>"] } ]
#   }
# Keep the samples independent of review.sensitivePrefixes on purpose: dropping an entry there
# fails here. coverage: every file in dir must be sensitive or named in routine, so a new module
# fails this check until someone decides which it is.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Policy.ps1')

# The kit floor is checked for every project, whatever project.json says.
$kitSamples = @('.github/workflows/ci.yml', '.claude/scripts/Policy.ps1', '.claude/project.json',
    '.agents/skills/issue/SKILL.md', 'CLAUDE.md', 'AGENTS.md', 'GEMINI.md')
$kitHighRisk = @('.claude/project.json', '.claude/project-rules.md', '.claude/kit.lock', '.claude/commands/routing.md', '.claude/scripts/merge-pr.ps1', '.github/workflows/ci.yml')

$sc = $Project.selfcheck
$bad = @()
if (-not $sc -or -not @($sc.mustBeSensitive).Count) { $bad += 'project.json has no selfcheck.mustBeSensitive samples' }
foreach ($p in @($kitSamples) + @($sc.mustBeSensitive)) { if ($p -and @(Get-SensitivePaths @($p)).Count -ne 1) { $bad += "not sensitive: $p" } }
foreach ($p in $kitHighRisk) { if (-not (Get-HighRiskReason @() @($p))) { $bad += "not high-risk: $p" } }
foreach ($p in @($sc.mustBeOwnerOnly)) { if ($p -and @(Get-OwnerOnlyPaths @($p) -LocalOnly).Count -ne 1) { $bad += "not owner-only: $p" } }
foreach ($p in @($sc.mustBeRoutine)) { if ($p -and @(Get-SensitivePaths @($p)).Count -ne 0) { $bad += "unexpectedly sensitive: $p" } }

$root = Get-ProjectRoot
foreach ($c in @($sc.coverage)) {
    if (-not $c -or -not $c.dir) { continue }
    $dir = Join-Path $root $c.dir
    if (-not (Test-Path -LiteralPath $dir)) { $bad += "missing coverage dir $($c.dir)"; continue }
    $filter = if ($c.filter) { [string]$c.filter } else { '*' }
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter $filter -File | ForEach-Object Name)) {
        if (@($c.routine) -contains $f) { continue }
        $rel = ($c.dir.TrimEnd('/', '\') + '/' + $f).Replace('\', '/')
        if (@(Get-SensitivePaths @($rel)).Count -ne 1) {
            $bad += "$rel is neither in review.sensitivePrefixes nor in selfcheck.coverage routine"
        }
    }
}
if ($bad.Count) { $bad | ForEach-Object { Write-Output "policy-selfcheck: $_" }; exit 1 }
Write-Output 'policy-selfcheck: ok'
exit 0
