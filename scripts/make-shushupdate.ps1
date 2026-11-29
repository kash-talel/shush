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
$members = [ordered]@{
  'installer.exe'          = (Resolve-Path -LiteralPath $Installer).Path
  'release.json'           = (Join-Path $FeedDir 'release.json')
  'release.json.minisig'   = (Join-Path $FeedDir 'release.json.minisig')
  'freshness.json'         = (Join-Path $FeedDir 'freshness.json')
  'freshness.json.minisig' = (Join-Path $FeedDir 'freshness.json.minisig')
}
if (Test-Path -LiteralPath $Out) { Remove-Item -LiteralPath $Out }
$zip = [IO.Compression.ZipFile]::Open($Out, 'Create')
try {
  foreach ($name in $members.Keys) {
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $members[$name], $name, 'Optimal')
  }
} finally { $zip.Dispose() }
Write-Host "wrote $Out"
