# Checks that .claude/scripts/install-main.ps1 never leaves shush closed (#266).
#
#   powershell -NoProfile -File docs/testing/installer/install-main-relaunch.ps1
#
# Runs the script's own text from step 4 (close the app) to the end, with every command that
# touches processes, the installer or the vault replaced by a stub: nothing is built, closed,
# installed or started, and %APPDATA% / %LOCALAPPDATA% are not used.

$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot '..\..\..\.claude\scripts\install-main.ps1'
$text = Get-Content -LiteralPath $script -Raw
$marker = $text.IndexOf('# From here on shush may be closed')
if ($marker -lt 0) { throw 'start marker not found in install-main.ps1' }

$root = Join-Path ([IO.Path]::GetTempPath()) "shush-relaunch-test-$PID"
New-Item -ItemType Directory -Force -Path (Join-Path $root 'app'), (Join-Path $root 'appdata\com.shush.vault'), (Join-Path $root 'state') | Out-Null
Set-Content -LiteralPath (Join-Path $root 'app\shush.exe') -Value 'stub'
Set-Content -LiteralPath (Join-Path $root 'appdata\com.shush.vault\vault.shush') -Value 'stub'

$harness = @'
param([string]$Root, [string]$Fail, [switch]$CloseApp, [switch]$Launch, [switch]$NotRunning)
$ErrorActionPreference = 'Stop'
$env:APPDATA = Join-Path $Root 'appdata'
$state = Join-Path $Root 'state'
$stateFile = Join-Path $state 'installed.json'
$installed = [pscustomobject]@{ Version = '0'; Dir = (Join-Path $Root 'app'); Exe = (Join-Path $Root 'app\shush.exe') }
$setup = [pscustomobject]@{ Name = 'setup.exe'; FullName = (Join-Path $Root 'setup.exe') }
$wt = $Root; $commit = '0123456789abcdef'; $subject = 'test'; $Ref = 'test'
$buildStart = (Get-Date).AddHours(-1)
if ($Fail -eq 'stale-exe') { $buildStart = (Get-Date).AddHours(1) }
$script:running = -not $NotRunning

function Step($m) { }
function Note($m) { Write-Host "note: $m" }
function Get-RunningApp($dir) {
    if ($script:running) {
        $p = [pscustomobject]@{ Count = 1 }   # 5.1 gives a lone PSCustomObject no .Count
        $p | Add-Member -MemberType ScriptMethod -Name CloseMainWindow -Value { $script:running = $false; $true }   # ends the close wait
        return @($p)
    }
    return @()
}
function Stop-InstallProcs($dir) {
    $script:running = $false
    if ($Fail -eq 'close') { throw 'boom: close' }
    return $true
}
function Get-Installed { return $installed }
function Wait-Installer($exe) { return $Fail -ne 'installer-busy' }
function Start-Sleep { }
function Copy-Item { if ($Fail -eq 'backup') { throw 'boom: backup' } }
function Start-Process {
    param($FilePath, $ArgumentList, $WindowStyle, [switch]$Wait, [switch]$PassThru)
    if ($FilePath -eq $setup.FullName) {
        if ($Fail -in 'installer-throws', 'installer-busy') { throw 'boom: installer' }
        return [pscustomobject]@{ ExitCode = $(if ($Fail -eq 'installer-exit') { 1 } else { 0 }) }
    }
    if ($FilePath -eq 'powershell') { return [pscustomobject]@{ ExitCode = 0 } }
    Write-Host "LAUNCH $FilePath"   # Write-Host: pipeline output is dropped while an error unwinds
    if ($Fail -eq 'relaunch-too') { throw 'boom: relaunch' }
}
if ($Fail -eq 'relaunch-too') { function Copy-Item { throw 'boom: backup' } }
'@

$runner = Join-Path $root 'harness.ps1'
Set-Content -LiteralPath $runner -Value ($harness + "`r`n" + $text.Substring($marker)) -Encoding ascii

$script:failures = 0
function Check([string]$name, [string[]]$flags, [int]$launches, [int]$exit, [string]$expect) {
    $ErrorActionPreference = 'Continue'   # the child's error text is expected output here
    $out = (& powershell -NoProfile -ExecutionPolicy Bypass -File $runner -Root $root @flags 2>&1 | Out-String)
    $code = $LASTEXITCODE
    $n = ([regex]::Matches($out, '(?m)^LAUNCH ')).Count
    if ($n -eq $launches -and $code -eq $exit -and (-not $expect -or $out.Contains($expect))) { "PASS $name" }
    else {
        $script:failures++
        "FAIL $name (launches $n, want $launches; exit $code, want $exit)"
        $out
    }
}

try {
    Check 'backup fails: relaunch' @('-Fail', 'backup', '-CloseApp') 1 1 'boom: backup'
    Check 'closing fails: relaunch' @('-Fail', 'close', '-CloseApp') 1 1 'boom: close'
    Check 'installer exit code: relaunch once' @('-Fail', 'installer-exit', '-CloseApp', '-Launch') 1 1 'installer exited with code 1'
    Check 'installer cannot start: relaunch' @('-Fail', 'installer-throws', '-CloseApp') 1 1 'boom: installer'
    Check 'installer still running (Ctrl+C): no launch' @('-Fail', 'installer-busy', '-CloseApp') 0 1 'installer is still running'
    Check 'post-install check fails: relaunch' @('-Fail', 'stale-exe', '-CloseApp') 1 1 'is older than this build'
    Check 'failed relaunch keeps the first error' @('-Fail', 'relaunch-too', '-CloseApp') 1 1 'boom: backup'
    Check 'app was not running, no -Launch: stays closed' @('-Fail', 'backup', '-NotRunning') 0 1 'boom: backup'
    Check 'running without -CloseApp: left alone' @('-Launch') 0 2 ''
    Check 'success with -Launch: one launch' @('-CloseApp', '-Launch') 1 0 ''
    Check 'success without -Launch: no launch' @('-CloseApp') 0 0 ''
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:failures) { "$($script:failures) case(s) failed"; exit 1 }
'all cases passed'
