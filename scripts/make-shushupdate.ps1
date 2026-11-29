# Packs an offline update file (.shushupdate, issue #202) from a signed feed's files.
# The file is a zip of exactly five members, under these exact names (see
# src-tauri/src/update/bundle.rs): installer.exe, release.json, release.json.minisig,
# freshness.json, freshness.json.minisig. Use the freshness pair from the feed at the time you
# pack: the app refuses a bundle once its freshness has expired (at most 14 days).
param(
  [Parameter(Mandatory)][string]$Installer,
  [Parameter(Mandatory)][string]$FeedDir,   # folder holding the four feed files
  [Parameter(Mandatory)][string]$Out
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
# .NET resolves relative paths against the process directory, not $PWD: pass it full paths only.
$feed = (Resolve-Path -LiteralPath $FeedDir).Path
$Out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
$members = [ordered]@{
  'installer.exe'          = (Resolve-Path -LiteralPath $Installer).Path
  'release.json'           = (Resolve-Path -LiteralPath (Join-Path $feed 'release.json')).Path
  'release.json.minisig'   = (Resolve-Path -LiteralPath (Join-Path $feed 'release.json.minisig')).Path
  'freshness.json'         = (Resolve-Path -LiteralPath (Join-Path $feed 'freshness.json')).Path
  'freshness.json.minisig' = (Resolve-Path -LiteralPath (Join-Path $feed 'freshness.json.minisig')).Path
}
if (Test-Path -LiteralPath $Out) { Remove-Item -LiteralPath $Out }
$zip = [IO.Compression.ZipFile]::Open($Out, 'Create')
$ok = $false
try {
  foreach ($name in $members.Keys) {
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $members[$name], $name, 'Optimal')
  }
  $ok = $true
} finally {
  $zip.Dispose()
  # Never leave a half-written bundle behind.
  if (-not $ok) { Remove-Item -LiteralPath $Out -ErrorAction SilentlyContinue }
}
Write-Host "wrote $Out"
