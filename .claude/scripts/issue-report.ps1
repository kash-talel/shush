# How the /issue dispatcher waits for its agents and for long commands: through a file.
#
# In an interactive Claude session an agent always starts in the background, whatever the dispatcher
# asks for, and Claude Code ends a dispatcher that stops to wait: at the first notice that an agent has
# only paused, or at once when /issue runs in the foreground. So the dispatcher never stops. The agent
# saves its final report here, and the dispatcher runs -Wait in the foreground until it is there.
#
# Usage:  powershell -NoProfile -File .claude/scripts/issue-report.ps1 -Number N -Role <role> ...
#   -Save <file>   the agent: store the final report. worker and review need a STATUS:/VERDICT: line.
#   -Wait          the dispatcher: waits up to -Seconds (under the 10-minute limit of a foreground
#                  command), then prints one of
#                    READY <path>   the report, followed by its text
#                    WAITING ...    not there yet: run the same command again
#                    LOST ...       nothing for $LostHours hours: give up
#   -Run "<script>.ps1 -Pr N [-Review]"   the dispatcher, in the background: runs merge-pr.ps1 or
#                  agy-gate.ps1 and saves "EXIT: <code>" plus its output as the report. Exits with its code.
#
# Reports live in the shared git dir, so every worktree sees them. Set-Claim deletes the old ones when a
# run takes the issue. Reading one never deletes it: Claude Code moves a running -Wait to the background
# when a message arrives, so two waits may read the same report. A command that is run a second time
# therefore has a role of its own, `retry`.

param(
    [Parameter(Mandatory = $true)][int]$Number,
    [Parameter(Mandatory = $true)][ValidateSet('worker', 'review', 'agy', 'command', 'retry')][string]$Role,
    [string]$Save = '',
    [switch]$Wait,
    [string]$Run = '',
    [int]$Seconds = 540
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Policy.ps1')
. (Join-Path $PSScriptRoot 'Claim.ps1')
$LostHours = 7   # shorter than a claim lasts
$file = Get-ReportFile $Number $Role

# A reader must never see half a report: write beside it, then rename.
function Save-Report([string]$Text) {
    $temp = "$file.$PID.tmp"
    [IO.File]::WriteAllText($temp, $Text)
    Move-Item -LiteralPath $temp -Destination $file -Force
}

if ($Save) {
    if (-not (Test-Path -LiteralPath $Save)) { Write-Output "NOT SAVED: no file $Save"; exit 1 }
    $text = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $Save).ProviderPath)
    $need = @{ worker = 'STATUS'; review = 'VERDICT' }[$Role]
    if ($need -and $text -notmatch "(?m)^\s*${need}\s*:\s*\S") { Write-Output "NOT SAVED: the report has no ${need}: line"; exit 1 }
    Save-Report $text
    Write-Output "SAVED the $Role report for issue #$Number"
    exit 0
}

if ($Run) {
    if ($Run -notmatch '^(merge-pr|agy-gate)\.ps1 -Pr (\d+)( -Review)?$') { Write-Output "REFUSED: -Run takes merge-pr.ps1 or agy-gate.ps1 with -Pr N [-Review], not: $Run"; exit 1 }
    $more = @('-Pr', $Matches[2]); if ($Matches[3]) { $more += '-Review' }
    $script = Join-Path $PSScriptRoot "$($Matches[1]).ps1"
    Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    $ErrorActionPreference = 'Continue'
    $out = (& powershell -NoProfile -ExecutionPolicy Bypass -File $script @more 2>&1 | Out-String -Width 4096)
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    Save-Report "EXIT: $code`n$out"
    Write-Output $out
    exit $code
}

if (-not $Wait) { Write-Output 'Nothing to do: pass -Save, -Wait or -Run'; exit 1 }
$until = [DateTime]::UtcNow.AddSeconds($Seconds)
while (-not (Test-Path -LiteralPath $file)) {
    if ([DateTime]::UtcNow -ge $until) {
        $since = Get-ClaimAge $Number
        if ($since -and $since.TotalHours -ge $LostHours) {
            Write-Output "LOST: no $Role report for issue #$Number after $LostHours hours. Nothing was labelled. If nothing works on it any more, /issue $Number force takes it up again."
        } else {
            Write-Output "WAITING: no $Role report for issue #$Number yet$(if ($since) { " ($([int]$since.TotalMinutes) min into this run)" }). Run this command again."
        }
        exit 0
    }
    Start-Sleep -Milliseconds 1000
}
$text = [IO.File]::ReadAllText($file)
Write-Output "READY $file"
Write-Output $text.TrimEnd()
exit 0
