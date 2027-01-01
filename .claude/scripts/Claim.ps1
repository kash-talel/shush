# Which issue a running /issue has taken, so a second one (another session, or the same one while
# the first works in the background) picks something else. Dot-source it after Policy.ps1.
#
#   Get-Claim $n       -> $null, or the text "since HH:mm" while another run holds issue $n
#   Set-Claim $n       -> $true when this run now holds it, $false when another run got there first
#   Update-Claim $n $run   the run is still at work: its $ClaimHours start again (issue-report.ps1 -Wait)
#   Complete-Claim $n $run -> $true, the claim is gone; $false when another run holds the issue, whose claim
#                      stays (issue-finish.ps1). Without a run id it removes any claim.
#   Remove-Claim $n    removes any claim
#   Get-ClaimRun $n    -> the id of the run that took issue $n last, or '' when it is finished. Its age does
#                      not matter: a long run keeps its issue until another run takes it.
#   Get-ReportFile $n $run $role   where that run's agents leave their reports (issue-report.ps1)
#
# A claim is a file in the shared git dir naming the Claude process that made it. It ends when that
# process does, $ClaimHours hours after its last renewal, or when issue-finish.ps1 removes it. A run stopped by hand in a
# session that lives on leaves its claim: `/issue <n> force` takes the issue over.
. (Join-Path $PSScriptRoot 'Guard.ps1')
$ClaimHours = 8

function Get-ClaimFile([int]$n) { return Join-Path (Get-KitLockDir) "claim-$n.json" }
function Get-ReportFile([int]$n, [string]$run, [string]$role) { return Join-Path (Get-KitLockDir) "report-$n-$run-$role.txt" }
# A claim is read without the lock while others renew it, and Windows refuses to open a file that another
# process has open for writing (or, for a writer, for reading). So both sides try for a moment.
function Invoke-ClaimIO([scriptblock]$io) {
    foreach ($try in 1..10) {
        try { return & $io } catch { if ($try -eq 10) { throw }; Start-Sleep -Milliseconds 50 }
    }
}
function Read-ClaimFile([string]$f) {   # $null when there is none, or it cannot be read
    try { return (Invoke-ClaimIO { if (Test-Path -LiteralPath $f) { [IO.File]::ReadAllText($f) } }) | ConvertFrom-Json } catch { return $null }
}
function Write-ClaimFile([string]$f, $claim) {
    $json = $claim | ConvertTo-Json -Compress
    Invoke-ClaimIO { [IO.File]::WriteAllText($f, $json) }
}
function Get-ClaimRun([int]$n) { return [string](Read-ClaimFile (Get-ClaimFile $n)).run }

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
    $c = Read-ClaimFile $f
    if (-not $c) { return $null }
    try { $at = [datetimeoffset]$c.at } catch { return $null }   # a broken claim must not block an issue for good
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
        Write-ClaimFile $claimFile @{ at = [datetimeoffset]::Now.ToString('o'); pid = $me.id; started = $me.started; run = $run }
        return $true
    }
}

function Update-Claim([int]$n, [string]$run) {
    $claimFile = Get-ClaimFile $n
    Invoke-Exclusive -Name 'claims' -Action {
        $c = Read-ClaimFile $claimFile
        if (-not $c -or [string]$c.run -ne $run) { return }   # finished, or another run has it now
        $c.at = [datetimeoffset]::Now.ToString('o')
        Write-ClaimFile $claimFile $c
    }
}

function Complete-Claim([int]$n, [string]$run) {
    $claimFile = Get-ClaimFile $n
    return Invoke-Exclusive -Name 'claims' -Action {   # so no takeover fits between the check and the removal
        $holder = [string](Read-ClaimFile $claimFile).run
        if ($run -and $holder -and $holder -ne $run) { return $false }
        Remove-Claim $n
        return $true
    }
}

function Remove-Claim([int]$n) {
    $claimFile = Get-ClaimFile $n
    # A reader blocks the removal too. If it never works, the claim ends as an abandoned one does.
    try { Invoke-ClaimIO { if (Test-Path -LiteralPath $claimFile) { Remove-Item -LiteralPath $claimFile -Force -ErrorAction Stop } } } catch { }
}
