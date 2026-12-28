# Which issue a running /issue has taken, so a second one (another session, or the same one while
# the first works in the background) picks something else. Dot-source it after Policy.ps1.
#
#   Get-Claim $n       -> $null, or the text "since HH:mm" while another run holds issue $n
#   Set-Claim $n       -> $true when this run now holds it, $false when another run got there first
#   Remove-Claim $n    (issue-finish.ps1)
#   Get-ClaimRun $n    -> the id of the run that holds issue $n, or ''
#   Get-ReportFile $n $run $role   where that run's agents leave their reports (issue-report.ps1)
#
# A claim is a file in the shared git dir naming the Claude process that made it. It ends when that
# process does, after $ClaimHours, or when issue-finish.ps1 removes it. A run stopped by hand in a
# session that lives on leaves its claim: `/issue <n> force` takes the issue over.
. (Join-Path $PSScriptRoot 'Guard.ps1')
$ClaimHours = 8

function Get-ClaimFile([int]$n) { return Join-Path (Get-KitLockDir) "claim-$n.json" }
function Get-ReportFile([int]$n, [string]$run, [string]$role) { return Join-Path (Get-KitLockDir) "report-$n-$run-$role.txt" }
function Get-ClaimRun([int]$n) {
    if (-not (Get-Claim $n)) { return '' }
    try { return [string]([IO.File]::ReadAllText((Get-ClaimFile $n)) | ConvertFrom-Json).run } catch { return '' }
}

# The Claude process above this script: @{ id; started }, or $null when there is none.
function Get-ClaudeProcess {
    try {
        $all = @{}
        foreach ($p in @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, Name, CommandLine)) { $all[[int]$p.ProcessId] = $p }
        $at = $all[$PID]
        for ($i = 0; $i -lt 20 -and $at; $i++) {
            if ($at.Name -eq 'claude.exe' -or ($at.Name -eq 'node.exe' -and $at.CommandLine -match 'claude')) {
                return @{ id = [int]$at.ProcessId; started = (Get-Process -Id $at.ProcessId).StartTime.ToUniversalTime().ToString('o') }
            }
            $at = $all[[int]$at.ParentProcessId]
        }
    } catch { }
    return $null
}

function Get-Claim([int]$n) { return Read-Claim (Get-ClaimFile $n) }
function Read-Claim([string]$f) {
    if (-not (Test-Path -LiteralPath $f)) { return $null }
    try {
        $c = [IO.File]::ReadAllText($f) | ConvertFrom-Json
        $at = [datetimeoffset]$c.at
    } catch { return $null }   # a broken claim must not block an issue for good
    if ($at.AddHours($ClaimHours) -le [datetimeoffset]::Now) { return $null }
    if ($c.pid) {
        $p = Get-Process -Id ([int]$c.pid) -ErrorAction SilentlyContinue
        if (-not $p -or $p.StartTime.ToUniversalTime().ToString('o') -ne [string]$c.started) { return $null }
    }
    return "since $($at.ToLocalTime().ToString('HH:mm'))"
}

function Set-Claim([int]$n, [switch]$Force) {
    $me = Get-ClaudeProcess; $claimFile = Get-ClaimFile $n   # before the lock: they start processes
    $oldReports = Get-ReportFile $n '*' '*'; $run = [guid]::NewGuid().ToString('N').Substring(0, 8)
    return Invoke-Exclusive -Name 'claims' -Action {
        if (-not $Force -and (Read-Claim $claimFile)) { return $false }
        Remove-Item -Path $oldReports -Force -ErrorAction SilentlyContinue   # earlier runs'
        [IO.File]::WriteAllText($claimFile, (@{ at = [datetimeoffset]::Now.ToString('o'); pid = $me.id; started = $me.started; run = $run } | ConvertTo-Json -Compress))
        return $true
    }
}

function Remove-Claim([int]$n) { Remove-Item -LiteralPath (Get-ClaimFile $n) -Force -ErrorAction SilentlyContinue }
