# Loads the project's own settings from <repo>/.claude/project.json. Dot-source it; it sets
# $Project (the parsed JSON) and fails closed when the file or a required key is missing.
# Nothing project-specific lives in the kit: every name, path list and command comes from here.
#
# Required keys:  id, description (a phrase: "<name>, a <what> where security matters")
# Optional keys get the defaults below, so a minimal project.json is valid.

[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)

# Runs a native command (git, gh) and returns its stdout lines, with stderr dropped. Windows
# PowerShell 5.1 turns any stderr line into a terminating error under $ErrorActionPreference =
# 'Stop' even with 2>$null (nerd#3: a gh notice or a git LF->CRLF warning crashed the script), so
# the preference is 'Continue' for the call only. Callers still check $LASTEXITCODE.
# The odd names: the script block sees these locals, and must not pick one up by accident.
function Invoke-Quiet([scriptblock]$quietCommand) {
    $quietOld = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { & $quietCommand 2>$null } finally { $ErrorActionPreference = $quietOld }
}

function Get-ProjectRoot {
    $top = Invoke-Quiet { git -C $PSScriptRoot rev-parse --show-toplevel }
    if ($LASTEXITCODE -ne 0 -or -not $top) { throw 'Project: not inside a git repository' }
    return ([string]$top).Trim()
}

function Read-ProjectConfig {
    $path = Join-Path (Get-ProjectRoot) '.claude\project.json'
    if (-not (Test-Path -LiteralPath $path)) { throw "Project: $path is missing (see the kit's templates/project.json)" }
    $cfg = [IO.File]::ReadAllText($path) | ConvertFrom-Json
    foreach ($k in 'id', 'description') {
        if (-not $cfg.$k) { throw "Project: project.json has no '$k'" }
    }
    if ([string]$cfg.id -notmatch '^[a-z0-9-]+$') { throw "Project: id '$($cfg.id)' must be lowercase letters, digits and dashes" }

    $defaultSpecPaths = 'the specs named in .claude/project-rules.md (Specs) or CLAUDE.md, if any'
    $defaults = [ordered]@{
        specPaths   = $defaultSpecPaths
        compatNotes = 'data files written by an earlier version'
        ciSummary   = 'the checks in .github/workflows on a clean runner'
        models      = [pscustomobject]@{ default = 'claude-sonnet-5.5'; high = 'claude-opus-5.5'; docs = 'gemini-4-hydrogen'
            review = 'gemini-4-hydrogen-high'; brief = 'gemini-4-hydrogen-high'; digest = 'gemini-4-hydrogen-high' }
        review      = [pscustomobject]@{}
        agy         = [pscustomobject]@{ blockedPrefixes = @('.claude/', '.agents/', '.github/') }
        hydrogen    = [pscustomobject]@{ secretPatterns = @() }
        worktree    = [pscustomobject]@{ ignoreDirty = @() }
    }
    foreach ($k in $defaults.Keys) {
        if (-not ($cfg.PSObject.Properties.Name -contains $k)) { $cfg | Add-Member -NotePropertyName $k -NotePropertyValue $defaults[$k] }
    }
    # A blank specPaths means the same as none: it must not stop the prompts from rendering.
    if (-not ([string]$cfg.specPaths).Trim()) { $cfg.specPaths = $defaultSpecPaths }
    # models: merged per key, so a partial object never yields an empty model name.
    foreach ($p in $defaults.models.PSObject.Properties) {
        if (-not $cfg.models.($p.Name)) { $cfg.models | Add-Member -Force -NotePropertyName $p.Name -NotePropertyValue $p.Value }
    }
    if (-not $cfg.models.docsTarget) { $cfg.models | Add-Member -Force -NotePropertyName docsTarget -NotePropertyValue "$($cfg.models.docs)-high" }
    $reviewDefaults = [ordered]@{
        labels = @('severity:critical', 'severity:high', 'review-required'); titleWords = @('Security', 'Release', 'CI', 'Pipeline')
        sensitivePrefixes = @('.github/', '.claude/', 'CLAUDE.md'); highRiskLabels = @('severity:critical', 'severity:high')
        highRiskTitleWords = @('Security', 'Release', 'CI', 'Pipeline')
        highRiskPrefixes = @('.github/', '.claude/scripts/', '.claude/agents/', '.claude/skills/issue/', '.claude/settings', '.claude/project.json')
        opusLabels = @(); spotCheckOneIn = 4; firstPassUnavailable = 'merge'
    }
    foreach ($k in $reviewDefaults.Keys) {
        if (-not ($cfg.review.PSObject.Properties.Name -contains $k)) { $cfg.review | Add-Member -NotePropertyName $k -NotePropertyValue $reviewDefaults[$k] }
    }
    # A typo must not silently mean "merge".
    if (@('merge', 'review') -notcontains [string]$cfg.review.firstPassUnavailable) {
        throw "Project: review.firstPassUnavailable must be 'merge' or 'review'"
    }
    # Junction folders (worktree.shared[].path, worktree.slot.path) never count as unsaved work.
    $ig = @($cfg.worktree.ignoreDirty) + @($cfg.worktree.shared | ForEach-Object { if ($_) { $_.path } })
    if ($cfg.worktree.slot) { $ig += $cfg.worktree.slot.path }
    $ig = @($ig | Where-Object { $_ } | ForEach-Object { ([string]$_).Replace('\', '/').TrimEnd('/') } | Select-Object -Unique)
    $cfg.worktree | Add-Member -Force -NotePropertyName ignoreDirty -NotePropertyValue $ig
    return $cfg
}

$Project = Read-ProjectConfig

# True for a `git status --porcelain` line that is an untracked junction/build folder named in
# project.json worktree.ignoreDirty (e.g. "target"), which must not make a worktree
# count as having unsaved work.
function Test-IgnoredDirty([string]$line) {
    foreach ($p in @($Project.worktree.ignoreDirty)) {
        if (-not $p) { continue }
        $q = ([string]$p).Replace('\', '/').TrimEnd('/')
        if ($line -match ('^\?\? ' + [regex]::Escape($q) + '(/|$)')) { return $true }
    }
    return $false
}

# A kit prompt file with {{key}} filled from project.json (description, specPaths, compatNotes,
# ciSummary).
# An unknown {{key}} fails closed instead of reaching a model half-filled.
function Read-ProjectTemplate([string]$Name) {
    $t = [IO.File]::ReadAllText((Join-Path $PSScriptRoot $Name))
    return [regex]::Replace($t, '\{\{(\w+)\}\}', {
        param($m)
        $v = $Project.($m.Groups[1].Value)
        if (-not $v) { throw "Project: $Name needs '$($m.Groups[1].Value)' in project.json" }
        return [string]$v
    })
}
