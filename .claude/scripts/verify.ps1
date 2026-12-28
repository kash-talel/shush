# Local verification for /issue runners. Runs the project's checks from project.json
# (verify.steps) and prints one line per step and, for a failing step, only the part of its
# output needed to fix it.
#
# Usage:  powershell -NoProfile -File .claude/scripts/verify.ps1 [-Full] [-Test <name filter>]
#         -Full  run everything even when the change is Markdown-only
#         -Test  run only verify.quickTest with {filter} replaced (quick re-check of one test)
# Exit:   0 all passed (or docs-only, skipped)   1 a step failed
# CI re-runs the checks on a clean machine before merge-pr.ps1 merges.
#
# project.json:
#   "verify": {
#     "env": ".claude/scripts/issue-env.ps1",        optional, dot-sourced first (PATH, ports, ...)
#     "steps": [ { "name": "cargo test", "cmd": "cargo test -q", "dir": "", "filter": "rust-test" } ],
#     A step with "parallel": true starts first and runs beside the others. Only for a check that
#     shares no files or locks with them (a type check beside cargo, never two cargo builds).
#     "quickTest": { "cmd": "cargo test -q {filter}", "filter": "rust-test" }
#   }
# filter: what to print on failure. "head" (first 80 lines), "clippy", "rust-test",
#         "regex:<pattern>" (matching lines), "context:<n>:<pattern>" (matches plus n lines after). Anything else, or no match: the last 60 lines.

param([switch]$Full, [string]$Test = '')

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Project.ps1')
$root = Get-ProjectRoot
Set-Location $root
$v = $Project.verify
if (-not $v -or -not @($v.steps).Count) { Write-Output 'verify: project.json has no verify.steps'; exit 1 }
if ($v.env) {
    $envScript = Join-Path $root $v.env
    if (-not (Test-Path -LiteralPath $envScript)) { Write-Output "verify: verify.env $($v.env) is missing"; exit 1 }
    . $envScript
}

function Get-ChangedPaths {
    $a = @(Invoke-Quiet { git diff --name-only origin/main...HEAD })
    if ($LASTEXITCODE -ne 0) { $a += '<git-failed>' }   # fail closed: no docs-only skip
    $b = @(Invoke-Quiet { git diff --name-only HEAD })
    if ($LASTEXITCODE -ne 0) { $b += '<git-failed>' }   # fail closed: no docs-only skip
    $c = @(Invoke-Quiet { git ls-files --others --exclude-standard })
    if ($LASTEXITCODE -ne 0) { $c += '<git-failed>' }   # fail closed: no docs-only skip
    return @($a + $b + $c | Where-Object { $_ } | Select-Object -Unique)
}

if (-not $Full -and -not $Test) {
    $changed = Get-ChangedPaths
    if ($changed.Count -gt 0 -and -not ($changed | Where-Object { $_ -notmatch '\.md$' })) {
        Write-Output "verify: docs-only change ($($changed.Count) .md file(s)); build and tests skipped"
        exit 0
    }
}

function Select-Excerpt([string]$filter, [string[]]$o) {
    switch -regex ($filter) {
        '^head$' { return $o | Select-Object -First 80 }
        '^clippy$' { return $o | Where-Object { $_ -match '(error|warning)(\[\w+\])?:' } }
        '^rust-test$' {
            $first = $o | Where-Object { $_ -match '^failures:' } | Select-Object -First 1
            $i = if ($first) { [array]::IndexOf($o, $first) } else { -1 }
            if ($i -ge 0) { return $o[$i..($o.Count - 1)] }
            return $o | Where-Object { $_ -match '^error|FAILED|panicked' }
        }
        '^context:(\d+):(.+)$' { $n = [int]$Matches[1]; $rx = $Matches[2]; return $o | Select-String -Pattern $rx -Context 0, $n | ForEach-Object { $_.ToString() -split "`r?`n" } }
        '^regex:(.+)$' { $rx = $Matches[1]; return $o | Where-Object { $_ -match $rx } }
    }
    return @()
}

# Runs a command line through cmd so stderr is captured as text (PowerShell 5.1 would wrap it).
function Invoke-Step([string]$name, [string]$cmd, [string]$dir, [string]$filter) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Push-Location (Join-Path $root $dir)
    try { $out = @(& cmd /c "$cmd 2>&1"); $code = $LASTEXITCODE } finally { Pop-Location }
    return Write-StepResult $name ([int]$sw.Elapsed.TotalSeconds) $code $out $filter
}

function Write-StepResult([string]$name, [int]$secs, [int]$code, [string[]]$out, [string]$filter) {
    # [Console] writes, not Write-Output: the function's return value must stay a lone bool.
    if ($code -eq 0) { [Console]::WriteLine("ok   $name (${secs}s)"); return $true }
    [Console]::WriteLine("FAIL $name (${secs}s, exit $code)")
    $lines = @(Select-Excerpt $filter $out)
    if ($lines.Count -eq 0) { $lines = $out | Select-Object -Last 60 }
    $lines | Select-Object -First 150 | ForEach-Object { [Console]::WriteLine("     $_") }
    return $false
}

# Starts a "parallel" step; Complete-Step waits for it. Its output is read as it comes, so nothing blocks on a full pipe.
function Start-Step($step) {
    $i = New-Object Diagnostics.ProcessStartInfo 'cmd.exe', "/d /s /c `"$($step.cmd)`""
    $i.WorkingDirectory = Join-Path $root ([string]$step.dir)
    $i.UseShellExecute = $false
    $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($i)
    return [pscustomobject]@{ Step = $step; Process = $p; Out = $p.StandardOutput.ReadToEndAsync(); Err = $p.StandardError.ReadToEndAsync() }
}
function Complete-Step($run) {
    $run.Process.WaitForExit()
    $out = @(($run.Out.Result + "`n" + $run.Err.Result).TrimEnd() -split "`r?`n")
    $secs = [int]($run.Process.ExitTime - $run.Process.StartTime).TotalSeconds
    return Write-StepResult ([string]$run.Step.name) $secs $run.Process.ExitCode $out ([string]$run.Step.filter)
}

# Policy self-check (cheap, so it runs on every code run, -Test included; a docs-only run
# exits above, and a Policy or project.json change is never docs-only).
$selfcheck = @(& powershell -NoProfile -File (Join-Path $PSScriptRoot 'policy-selfcheck.ps1'))
if ($LASTEXITCODE -ne 0) { $selfcheck | ForEach-Object { [Console]::WriteLine($_) }; Write-Output 'verify: FAILED (policy self-check)'; exit 1 }

if ($Test) {
    if (-not $v.quickTest -or -not $v.quickTest.cmd) { Write-Output 'verify: -Test needs verify.quickTest in project.json'; exit 1 }
    if ($Test -notmatch '^[\w:.\-]+$') { Write-Output 'verify: -Test takes a test name filter (letters, digits, _ : . -)'; exit 1 }
    $ok = Invoke-Step "quick test $Test" ([string]$v.quickTest.cmd).Replace('{filter}', $Test) ([string]$v.quickTest.dir) ([string]$v.quickTest.filter)
    if ($ok) { exit 0 } else { exit 1 }
}

$ok = $true
$beside = New-Object Collections.ArrayList
try {
    foreach ($s in @(@($v.steps) | Where-Object { $_.parallel -eq $true })) { [void]$beside.Add((Start-Step $s)) }
    foreach ($s in @(@($v.steps) | Where-Object { $_.parallel -ne $true })) {
        $ok = (Invoke-Step ([string]$s.name) ([string]$s.cmd) ([string]$s.dir) ([string]$s.filter)) -and $ok
    }
    foreach ($b in $beside) { $ok = (Complete-Step $b) -and $ok }
} finally {
    # Only when something threw above: do not leave a check running behind.
    foreach ($b in $beside) { if (-not $b.Process.HasExited) { & cmd /c "taskkill /T /F /PID $($b.Process.Id) >nul 2>&1" } }
}

if ($ok) { Write-Output 'verify: all passed'; exit 0 }
Write-Output 'verify: FAILED (fix, then rerun; use -Test <name> to re-check one test)'
exit 1
