# How the /issue dispatcher waits for its agents and for long commands: through a file.
#
# In an interactive Claude session an agent always starts in the background, whatever the dispatcher
# asks for, and Claude Code ends a dispatcher that stops to wait: at the first notice that an agent has
# only paused, or at once when /issue runs in the foreground. So the dispatcher never stops. The agent
# saves its final report here, and the dispatcher runs -Wait in the foreground until it is there.
#
# Usage:  <report_command from issue-next.ps1> -Role <role> ...
#         (powershell -NoProfile -File <this script> -Id N-<run id>). One value, not two:
#         an agent that builds the command itself cannot leave half of it out.
#   -Save <file>   the agent: store the final report. worker and review need a STATUS:/VERDICT: line,
#                  and an ISSUE: line must name this issue.
#   -Wait          the dispatcher: waits up to -Seconds (under the 10-minute limit of a foreground
#                  command), then prints one of
#                    READY <path>   the report, followed by its text
#                    WAITING ...    not there yet: run the same command again
#                    LOST ...       nothing for $LostHours hours, or another run holds the issue now: give up
#   -Run "<script>.ps1 -Pr N [-Review]"   the dispatcher, in the background: runs merge-pr.ps1 or
#                  agy-gate.ps1 and saves "EXIT: <code>" plus its output as the report. Exits with its code.
#
# Reports live in the shared git dir, so every worktree sees them. The run id is in the file name, and a
# run that lost its claim (`/issue N force`) can neither save nor wait. Set-Claim deletes old reports.
# Reading one never deletes it: Claude Code moves a running -Wait to the background when a message
# arrives, so two waits may read the same report. A command that is run a second time therefore has a
# role of its own, `retry`.

param(
    [Parameter(Mandatory = $true)][ValidatePattern('^\d+-[0-9a-f]{8}$')][string]$Id,
    [Parameter(Mandatory = $true)][ValidateSet('worker', 'review', 'agy', 'command', 'retry')][string]$Role,
    [string]$Save = '',
    [switch]$Wait,
    [string]$Run = '',
    [int]$Seconds = 540
)

$ErrorActionPreference = 'Stop'
$Number = [int]($Id -split '-')[0]; $Claim = ($Id -split '-')[1]
. (Join-Path $PSScriptRoot 'Policy.ps1')
. (Join-Path $PSScriptRoot 'Claim.ps1')
$LostHours = 7   # for one role; the run as a whole ends with its claim
$file = Get-ReportFile $Number $Claim $Role
function Test-Mine { return (Get-ClaimRun $Number) -eq $Claim }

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
    if ($Role -ne 'agy' -and $text -match '(?m)^\s*ISSUE\s*:\s*#?(\d+)' -and [int]$Matches[1] -ne $Number) { Write-Output "NOT SAVED: the report is about issue #$($Matches[1]), not #$Number"; exit 1 }
    if (-not (Test-Mine)) { Write-Output "NOT SAVED: this run no longer holds issue #$Number. Do not retry; end with your report."; exit 1 }
    Save-Report $text
    Write-Output "SAVED the $Role report for issue #$Number"
    exit 0
}

if ($Run) {
    # Only these exact forms. merge-pr.ps1 must get nothing but -Pr: PowerShell completes a shortened
    # name, so "-Review" there would mean -Reviewed, which skips its checks.
    $why = if ($Run -cnotmatch '^(?:(merge-pr)\.ps1 -Pr (\d+)|(agy-gate)\.ps1 -Pr (\d+)( -Review)?)\z') { 'REFUSED: -Run takes "merge-pr.ps1 -Pr N" or "agy-gate.ps1 -Pr N [-Review]"' }
        elseif (-not (Test-Mine)) { "REFUSED: this run no longer holds issue #$Number" }
    if ($why) { Save-Report "EXIT: 1`n$why"; Write-Output $why; exit 1 }   # saved: a wait must not hang on it
    $gate = [bool]$Matches[3]
    $more = @('-Pr', $(if ($gate) { $Matches[4] } else { $Matches[2] })); if ($Matches[5]) { $more += '-Review' }
    $script = Join-Path $PSScriptRoot $(if ($gate) { 'agy-gate.ps1' } else { 'merge-pr.ps1' })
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
# When this run first waited for this role: a long earlier step must not use up this one's time.
$mark = Get-ReportFile $Number $Claim "$Role-since"
if ((Test-Mine) -and -not (Test-Path -LiteralPath $mark)) { [IO.File]::WriteAllText($mark, [datetimeoffset]::Now.ToString('o')) }
$until = [DateTime]::UtcNow.AddSeconds($Seconds)
while (-not (Test-Path -LiteralPath $file)) {
    if ([DateTime]::UtcNow -ge $until) {
        $since = try { [datetimeoffset]::Now - [datetimeoffset][IO.File]::ReadAllText($mark) } catch { $null }
        if (-not $since -or $since.TotalHours -ge $LostHours -or -not (Test-Mine)) {
            Write-Output "LOST: no $Role report for issue #$Number $(if (Test-Mine) { "after $LostHours hours" } else { 'and this run no longer holds it' }). Nothing was labelled. If nothing works on it any more, /issue $Number force takes it up again."
        } else {
            Write-Output "WAITING: no $Role report for issue #$Number yet ($([int]$since.TotalMinutes) min). Run this command again."
        }
        exit 0
    }
    Start-Sleep -Milliseconds 1000
}
$text = [IO.File]::ReadAllText($file)
Write-Output "READY $file"
Write-Output $text.TrimEnd()
exit 0
