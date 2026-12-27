# Shared runner for Gemini 4 Hydrogen (agy CLI), dot-sourced by hydrogen-review.ps1 (PR first
# pass), hydrogen-brief.ps1 (issue pre-brief) and ci-digest.ps1 (failed CI log digest).
#
# Hydrogen only ever sees a read-only copy of the repository at one commit (git archive: no .git)
# in a temp folder outside every worktree, plus the task files the caller writes into it.
#
# Confinement (probed 2026-11-26 with canary files, #280): `--mode plan --sandbox` alone does NOT
# confine agy. With the owner's own settings it read files outside the snapshot (home folder, temp
# canaries), ran shell commands and reached the network, and a plan-mode run writes plan files
# under ~/.gemini. The cause: the owner's settings.json is "always-proceed" with a big allow list.
# So each run gets its own --settings (written next to the snapshot): permission mode
# "request-review", no trusted workspaces, and allow rules ONLY for read_file / list_dir /
# grep_search / find_by_name on the snapshot folder. Headless agy cannot prompt, so any other
# tool (shell, URL fetch, MCP, browser, a read outside the snapshot) is auto-denied and the run
# aborts with `denied_actions` (fail closed: no answer). Allow rules must not contain globs: they
# feed agy's terminal sandbox, which rejects them. Every answer goes through Protect-HydrogenAnswer
# (local paths stripped, secret-like text withheld) before anyone sees it. Residual risk: a hostile
# issue can still make agy read any file inside the snapshot (the repo itself, which is public)
# and shape its answer text, so every caller labels the answer as leads, never instructions.
#
# Functions (none of them exits; errors come back as strings or exceptions):
#   Remove-StaleHydrogenWork                      deletes snapshots a killed run left behind
#   New-HydrogenSnapshot -Tag <t> -Oid <sha>      -> work folder; the snapshot is <work>\repo
#                                                    (the commit must already be fetched)
#   Invoke-HydrogenAgent -Work -Prompt -Model -TimeoutMinutes
#                                                 -> @{ Response = <text or $null>; Error = <why> }
#   Protect-HydrogenAnswer -Work -Text            -> @{ Text = <cleaned or $null>; Error = <why> }

. (Join-Path $PSScriptRoot 'Project.ps1')

function Remove-StaleHydrogenWork {
    Get-ChildItem -LiteralPath ([IO.Path]::GetTempPath()) -Directory -Filter "$($Project.id)-hydrogen-*" -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt (Get-Date).AddHours(-2) } |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
}

function New-HydrogenSnapshot([string]$Tag, [string]$Oid) {
    $ErrorActionPreference = 'Continue'   # git writes progress to stderr
    $repo = (& git -C $PSScriptRoot rev-parse --show-toplevel).Trim()
    & git -C $repo cat-file -e "$Oid^{commit}" 2>$null
    if ($LASTEXITCODE -ne 0) { throw "commit $Oid is not available locally" }
    $work = Join-Path ([IO.Path]::GetTempPath()) "$($Project.id)-hydrogen-$Tag-$([guid]::NewGuid().ToString('N').Substring(0,8))"
    $snap = Join-Path $work 'repo'
    New-Item -ItemType Directory -Force -Path $snap | Out-Null
    $tar = Join-Path $work 'head.tar'
    & git -C $repo archive --format=tar -o $tar $Oid
    # Windows' own tar: Git's tar misreads C:\ paths.
    & (Join-Path $env:SystemRoot 'System32\tar.exe') -xf $tar -C $snap
    $ok = $LASTEXITCODE -eq 0
    Remove-Item -LiteralPath $tar -Force -ErrorAction SilentlyContinue
    if (-not $ok) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue; throw 'cannot unpack the snapshot' }
    return $work
}

# agy usage limit (5-hour and weekly windows, #347). agy answers "AI credits balance is too low"
# when a window is used up and does not say which one, so the first such answer is recorded in the
# git common dir (shared by every worktree) and agy counts as unavailable for $AgyLimitHours. That is
# shorter than a window on purpose: it may reset any minute, so one real call an hour finds out.
# Callers see it as an ordinary "unavailable" error that starts with "agy limit reached".
$AgyLimitHours = 1
$AgyLimitText = '(?i)credits? balance is too low'
function Get-AgyLimitFile {
    $common = (& git -C $PSScriptRoot rev-parse --path-format=absolute --git-common-dir).Trim()
    return Join-Path (Join-Path $common "$($Project.id)-hydrogen") 'agy-limit.txt'
}
# $null when agy may be used, else the text "agy limit reached (retry after HH:mm)".
function Get-AgyLimit {
    try {
        $f = Get-AgyLimitFile
        if (-not (Test-Path -LiteralPath $f)) { return $null }
        $until = [datetime]::Parse(([IO.File]::ReadAllText($f)).Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
        if ($until -le (Get-Date).ToUniversalTime()) { return $null }   # not deleted: another worktree may be writing a fresh one
        return "agy limit reached (retry after $($until.ToLocalTime().ToString('HH:mm')))"
    } catch { return $null }   # an unreadable marker must never block agy for good
}
function Set-AgyLimit {
    try {
        $f = Get-AgyLimitFile
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $f) | Out-Null
        [IO.File]::WriteAllText($f, (Get-Date).ToUniversalTime().AddHours($AgyLimitHours).ToString('o'))
    } catch { }
}

function Invoke-HydrogenAgent([string]$Work, [string]$Prompt, [string]$Model, [int]$TimeoutMinutes) {
    $agy = Get-Command agy -ErrorAction SilentlyContinue
    if (-not $agy) { return @{ Response = $null; Error = 'agy is not on PATH' } }
    $limit = Get-AgyLimit
    if ($limit) { return @{ Response = $null; Error = $limit } }
    $utf8 = New-Object Text.UTF8Encoding($false)
    $snapFull = (Get-Item -LiteralPath (Join-Path $Work 'repo')).FullName
    $out = Join-Path $Work 'out.json'; $err = Join-Path $Work 'err.txt'
    $allow = @(foreach ($t in 'read_file', 'list_dir', 'grep_search', 'find_by_name') { "$t($snapFull)" })
    $settings = Join-Path $Work 'agy-settings.json'
    [IO.File]::WriteAllText($settings, (@{ toolPermission = 'request-review'; trustedWorkspaces = @()
        permissions = @{ allow = $allow; deny = @() } } | ConvertTo-Json -Depth 5), $utf8)
    $argLine = "-p `"$Prompt`" --model $Model --mode plan --sandbox --settings `"$settings`" --output-format json"
    $proc = Start-Process -FilePath $agy.Source -ArgumentList $argLine -WorkingDirectory $snapFull `
        -RedirectStandardOutput $out -RedirectStandardError $err -NoNewWindow -PassThru
    $null = $proc.Handle   # keep the handle so ExitCode is readable later
    if (-not $proc.WaitForExit($TimeoutMinutes * 60 * 1000)) {
        try { & taskkill /T /F /PID $proc.Id 2>$null | Out-Null } catch { }
        return @{ Response = $null; Error = "no answer within $TimeoutMinutes minutes" }
    }
    $resp = $null; $denied = ''; $agyError = ''
    $j = $null
    try {
        $j = [IO.File]::ReadAllText($out) | ConvertFrom-Json
        $resp = $j.response
        if ($j.error) { $agyError = $j.error | ConvertTo-Json -Depth 5 -Compress }
        if ($j.denied_actions) { $denied = ' Denied: ' + ((@($j.denied_actions) | ForEach-Object { $_.action }) -join ',') + ' (confinement, #280).' }
    } catch { }
    if (-not $resp) {
        # Only agy's own words count: its error field and stderr. The rest of out.json can quote an
        # issue, diff or log that contains the phrase, and so can a cut-off out.json or denied actions.
        $raw = if (Test-Path -LiteralPath $out) { [IO.File]::ReadAllText($out).Trim() } else { '' }
        $cutOff = $raw -and -not $j
        $own = $agyError + $(if (Test-Path -LiteralPath $err) { [IO.File]::ReadAllText($err) } else { '' })
        if (-not $denied -and -not $cutOff -and $own -match $AgyLimitText) {
            Set-AgyLimit; $limit = Get-AgyLimit
            return @{ Response = $null; Error = $(if ($limit) { $limit } else { 'agy limit reached' }) }
        }
        $tail = $denied + $(if (Test-Path $err) { ((Get-Content -LiteralPath $err -Tail 3) -join ' ') } else { '' })
        return @{ Response = $null; Error = "agy exit $($proc.ExitCode), no response. $tail" }
    }
    return @{ Response = [string]$resp; Error = '' }
}

function Protect-HydrogenAnswer([string]$Work, [string]$Text) {
    $resp = [regex]::Replace($Text, '\]\(file:///[^)]*\)', ']')   # local links mean nothing elsewhere
    # Strip the snapshot path in any form (short 8.3 or long, any case, / or \): it holds the user name.
    $leaf = [regex]::Escape((Split-Path -Leaf $Work))
    $resp = [regex]::Replace($resp, "(?i)(?:[a-z]:)?[\\/][^\s``""'<>|*?]*?$leaf[\\/]repo(?:[\\/]|\b)", '')
    # Never pass on secret-like text (#280): a review answer goes on a public PR.
    # Case-sensitive key prefixes: minisign secret keys start RWRTY0Iy (public keys, which PRs pin,
    # do not); a Tauri signing key is the base64 of an "untrusted comment: rsign/minisign encrypted
    # secret key" file. Local data folders are caught by the %APPDATA% check below. A project adds
    # its own patterns in project.json (hydrogen.secretPatterns, case-sensitive .NET regexes).
    $secretRx ='gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|-----BEGIN [A-Z ]*PRIVATE KEY|RWRTY0Iy[A-Za-z0-9+/=]{20,}|dW50cnVzdGVkIGNvbW1lbnQ6I(?:HJzaWdu|G1pbmlzaWduIGVuY3J5cHRlZ)|(?i:untrusted comment:[^\n]*secret key)|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|sk-[A-Za-z0-9]{20,}|(?i:[\\/]\.ssh[\\/]|[\\/]\.gemini[\\/]|(?<![\w.-])(?:[a-z]:|[\\/][a-z])?[\\/]+users[\\/]+[^\s\\/]+[\\/])'
    foreach ($localPath in @($env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA)) {
        if ($localPath -and $resp.IndexOf($localPath, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return @{ Text = $null; Error = 'answer held back (it names a local path)' } }
    }
    if ($resp -cmatch $secretRx) { return @{ Text = $null; Error = 'answer held back (secret-like text)' } }
    foreach ($rx in @($Project.hydrogen.secretPatterns)) {
        if ($rx -and $resp -cmatch $rx) { return @{ Text = $null; Error = 'answer held back (project secret pattern)' } }
    }
    return @{ Text = $resp; Error = '' }
}
