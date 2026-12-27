# Isolated git worktrees for /issue runs, so a runner never touches the main checkout
# (which may hold the owner's uncommitted work), and parallel runners never share a build dir.
#
#   -Create -Number 42   Make .claude/worktrees/issue-42 from a fresh origin/main (detached),
#                        link the build dirs, print the worktree path.
#   -Link                Link the build dirs into the CURRENT worktree (idempotent).
#                        Used by the Claude issue-worker inside an Agent-tool worktree.
#   -OwnDeps             Replace the CURRENT worktree's shared dependency junctions with its own
#                        install (worktree.shared[].ownCmd). Needed before changing a lockfile.
#                        -OwnNodeModules is the old name and still works.
#   -Remove -Path <dir>  Stop processes holding files in the worktree, unlink the build dirs,
#                        release its build slot, remove the worktree and prune. Releases a
#                        Claude Code agent lock left by a finished agent (see Unlock-AgentWorktree).
#   -Status              Show the build-slot pool and which worktree holds each slot.
#   -Prune               Remove leftover agent-*/issue-* worktrees whose work is pushed or merged
#                        (run by issue-next.ps1 before every /issue).
#
# project.json:
#   "worktree": {
#     "shared": [ { "path": "<dir>/node_modules", "lockfile": "<dir>/package-lock.json",
#                   "ownCmd": "npm ci --no-audit --no-fund", "ownDir": "<dir>" } ],
#     "slot":   { "path": "target", "max": 4, "pool": ".claude/build-slots",
#                 "clearOnLease": ["e2e"], "warmMarker": "debug" },
#     "ignoreDirty": [ extra untracked paths that never count as unsaved work ]
#   }
#
# Build dirs:
# - shared[]: junction to the MAIN checkout's folder, read-only by convention. Only linked when
#   the worktree's lockfile matches main's; otherwise the runner must run -OwnDeps. Never install
#   or update packages through the junction: it rewrites main's tree.
# - slot: junction to a LEASED slot in <pool>/slot-<k>. One worktree per slot at a time, so two
#   builds never write the same dir (shared targets give "Access is denied (os error 5)" when one
#   run relinks a test exe another is executing). Slots are reused across issues, so dependencies
#   stay compiled. A slot's lease is live while the worktree it names still exists, so a crashed
#   run's slot is reclaimed automatically once its worktree is removed; no PID tracking is involved.
#
# Junctions are always unlinked BEFORE the worktree is deleted: a recursive delete must never
# follow them into the main checkout or a slot. Every configured path must stay inside the
# worktree (checked below), so a bad project.json cannot point a delete anywhere else.

param(
    [switch]$Create,
    [switch]$Link,
    [switch]$OwnDeps,
    [switch]$OwnNodeModules,
    [switch]$Remove,
    [switch]$Status,
    [switch]$Prune,
    [int]$Number = 0,
    [string]$Path = ''
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Guard.ps1')   # also loads Project.ps1 ($Project, Test-IgnoredDirty)
if ($OwnNodeModules) { $OwnDeps = $true }

# A relative path inside the repo, with backslashes; throws on anything that could escape it.
function ConvertTo-RepoRel([string]$p, [string]$what) {
    $q = ([string]$p).Replace('/', '\').Trim('\')
    if (-not $q -or $q -match '(^|\\)\.\.(\\|$)' -or $q -match ':' -or $q.StartsWith('\')) {
        throw "project.json worktree.${what}: '$p' must be a relative path inside the repository"
    }
    return $q
}

$wtCfg = $Project.worktree
$Shared = @(foreach ($s in @($wtCfg.shared)) {
        if (-not $s -or -not $s.path) { continue }
        [pscustomobject]@{
            Path = ConvertTo-RepoRel $s.path 'shared.path'
            Lockfile = if ($s.lockfile) { ConvertTo-RepoRel $s.lockfile 'shared.lockfile' } else { '' }
            OwnCmd = [string]$s.ownCmd
            OwnDir = if ($s.ownDir) { ConvertTo-RepoRel $s.ownDir 'shared.ownDir' } else { '' }
        }
    })
$SlotPath = ''; $MaxSlots = 0; $PoolRel = '.claude\build-slots'; $ClearOnLease = @(); $WarmMarker = ''
if ($wtCfg.slot -and $wtCfg.slot.path) {
    $SlotPath = ConvertTo-RepoRel $wtCfg.slot.path 'slot.path'
    $MaxSlots = if ($wtCfg.slot.max) { [Math]::Max(1, [int]$wtCfg.slot.max) } else { 4 }   # each warm slot can be several GB
    if ($wtCfg.slot.pool) { $PoolRel = ConvertTo-RepoRel $wtCfg.slot.pool 'slot.pool' }
    $ClearOnLease = @(foreach ($c in @($wtCfg.slot.clearOnLease)) { if ($c) { ConvertTo-RepoRel $c 'slot.clearOnLease' } })
    $WarmMarker = [string]$wtCfg.slot.warmMarker
}
$Junctions = @($Shared | ForEach-Object Path) + @($SlotPath | Where-Object { $_ })

function Get-MainRoot {
    $common = (& git -C $PSScriptRoot rev-parse --path-format=absolute --git-common-dir).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'not inside a git repository' }
    return (Split-Path ([IO.Path]::GetFullPath($common)) -Parent)
}

function Get-Full([string]$p) { return [IO.Path]::GetFullPath($p).TrimEnd('\') }

function Test-Link([string]$p) {
    if (-not (Test-Path -LiteralPath $p)) { return $false }
    return [bool]((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)
}

function Remove-Link([string]$p) {
    if (Test-Link $p) { & cmd /c rmdir "$p" | Out-Null }   # removes the link only, never the target
    if (Test-Link $p) { throw "could not unlink $p" }
}

function Get-PoolDir([string]$main) {
    $pool = Join-Path $main $PoolRel
    if (-not (Test-Path -LiteralPath $pool)) {
        New-Item -ItemType Directory -Force -Path $pool | Out-Null
        [IO.File]::WriteAllText((Join-Path $pool '.gitignore'), "*`n")   # self-ignoring
    }
    return $pool
}

function Read-Lease([string]$file) {
    if (-not (Test-Path -LiteralPath $file)) { return $null }
    $t = [IO.File]::ReadAllText($file).Trim()
    if ($t) { return $t } else { return $null }
}

# Returns the slot directory leased to $wt, acquiring a free or stale one if needed.
function Get-SlotLease([string]$main, [string]$wt) {
    $pool = Get-PoolDir $main
    return Invoke-Exclusive -Name 'target-slots' -Action {
        $free = $null
        for ($k = 0; $k -lt $MaxSlots; $k++) {
            $lease = Join-Path $pool "slot-$k.lease"
            $holder = Read-Lease $lease
            if ($holder -and ($holder -ieq $wt)) { return (Join-Path $pool "slot-$k") }   # already ours
            $stale = (-not $holder) -or (-not (Test-Path -LiteralPath $holder))
            if ($stale -and $null -eq $free) { $free = $k }
        }
        if ($null -eq $free) {
            throw "all $MaxSlots build slots are leased (see -Status); finish or -Remove a worktree first"
        }
        [IO.File]::WriteAllText((Join-Path $pool "slot-$free.lease"), $wt)
        $dir = Join-Path $pool "slot-$free"
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        return $dir
    }
}

function Clear-SlotLease([string]$main, [string]$wt) {
    if (-not $SlotPath) { return }
    $pool = Get-PoolDir $main
    Invoke-Exclusive -Name 'target-slots' -Action {
        for ($k = 0; $k -lt $MaxSlots; $k++) {
            $lease = Join-Path $pool "slot-$k.lease"
            if ((Read-Lease $lease) -ieq $wt) { Remove-Item -LiteralPath $lease -Force }
        }
    }
}

function Get-FileHashOrNull([string]$p) {
    if (-not (Test-Path -LiteralPath $p)) { return $null }
    return (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
}

function Add-Links([string]$wt, [string]$main) {
    if ($wt -ieq $main) { return }   # never link the main checkout into itself

    # shared: main's folder, only if the lockfiles match.
    foreach ($s in $Shared) {
        $dst = Join-Path $wt $s.Path
        $src = Join-Path $main $s.Path
        if ((Test-Path -LiteralPath $dst) -or -not (Test-Path -LiteralPath $src)) { continue }
        $same = (-not $s.Lockfile) -or ((Get-FileHashOrNull (Join-Path $wt $s.Lockfile)) -eq (Get-FileHashOrNull (Join-Path $main $s.Lockfile)))
        if ($same) {
            $parent = Split-Path $dst -Parent
            if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
            New-Item -ItemType Junction -Path $dst -Target $src | Out-Null
        } else {
            [Console]::Error.WriteLine("note: $($s.Lockfile) differs from main; run -OwnDeps for a private install")
        }
    }

    # slot: always a leased slot. A pre-existing real dir (made by a build before linking) is
    # left alone; it is private to this worktree and just builds cold.
    if (-not $SlotPath) { return }
    $tDst = Join-Path $wt $SlotPath
    if (-not (Test-Path -LiteralPath $tDst)) {
        $slot = Get-SlotLease $main $wt
        # Fresh lease: scratch data the previous issue left in the slot is not ours.
        foreach ($c in $ClearOnLease) {
            $x = Join-Path $slot $c
            if (Test-Path -LiteralPath $x) { Remove-Item -LiteralPath $x -Recurse -Force -ErrorAction SilentlyContinue }
        }
        $parent = Split-Path $tDst -Parent
        if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
        New-Item -ItemType Junction -Path $tDst -Target $slot | Out-Null
        [Console]::Error.WriteLine("build slot: $(Split-Path $slot -Leaf)")
    } elseif (Test-Link $tDst) {
        $null = Get-SlotLease $main $wt   # refresh/confirm the lease (idempotent)
    }
}

# Kill processes that keep files in the worktree open: app builds started from it, dev servers,
# compilers. Matched by executable path or command line containing the worktree path (or its
# slot), so nothing outside this run is touched.
function Stop-WorktreeProcesses([string]$wt, [string]$slot) {
    $needles = @("$wt\")   # trailing \ so issue-4 never matches issue-42
    if ($slot) { $needles += "$slot\" }
    foreach ($p in (Get-CimInstance Win32_Process)) {
        if ($p.ProcessId -eq $PID) { continue }
        $exe = [string]$p.ExecutablePath
        $cmd = [string]$p.CommandLine
        $hit = $false
        foreach ($n in $needles) {
            if ($exe.StartsWith($n, [StringComparison]::OrdinalIgnoreCase) -or
                $cmd.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = $true; break }
        }
        if (-not $hit) { continue }
        try {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop
            [Console]::Error.WriteLine("stopped: $($p.Name) ($($p.ProcessId))")
        } catch {}
    }
}

$main = Get-Full (Get-MainRoot)

if ($Create) {
    if ($Number -le 0) { throw '-Create needs -Number' }
    $wt = Join-Path $main ".claude\worktrees\issue-$Number"
    if (Test-Path -LiteralPath $wt) { throw "worktree already exists: $wt (remove it with -Remove -Path)" }
    & git -C $main fetch --quiet origin main
    if ($LASTEXITCODE -ne 0) { throw 'git fetch origin main failed' }
    & git -C $main worktree add --quiet --detach $wt origin/main
    if ($LASTEXITCODE -ne 0) { throw 'git worktree add failed' }
    Add-Links (Get-Full $wt) $main
    Write-Output $wt
    exit 0
}

if ($Link) {
    $wt = Get-Full ((& git rev-parse --show-toplevel).Trim())
    Add-Links $wt $main
    Write-Output "linked: $wt"
    exit 0
}

if ($OwnDeps) {
    $wt = Get-Full ((& git rev-parse --show-toplevel).Trim())
    if ($wt -ieq $main) { throw '-OwnDeps is for /issue worktrees, not the main checkout' }
    if (-not $Shared.Count) { Write-Output 'no shared dependency folders configured'; exit 0 }
    foreach ($s in $Shared) {
        Remove-Link (Join-Path $wt $s.Path)
        if (-not $s.OwnCmd) { [Console]::Error.WriteLine("note: no ownCmd for $($s.Path); unlinked only"); continue }
        Push-Location (Join-Path $wt $s.OwnDir)
        try {
            & cmd /c $s.OwnCmd
            if ($LASTEXITCODE -ne 0) { throw "$($s.OwnCmd) failed" }
        } finally { Pop-Location }
        Write-Output "private $($s.Path) installed in $wt"
    }
    exit 0
}

# Run a native command whose failure is handled by its exit code. Under 'Stop', Windows
# PowerShell 5.1 turns any stderr line into a terminating error even with 2>$null, which used to
# end the retry loop below (and issue-finish.ps1) on the first failed `git worktree remove`.
function Invoke-Native([scriptblock]$Command) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { & $Command 2>$null | Out-Null } finally { $ErrorActionPreference = $old }
    return $LASTEXITCODE
}

# The lock reason git records for a worktree, '' if it is locked without one, $null if unlocked.
# -z because a free-text reason may contain a newline.
function Get-WorktreeLock([string]$wt) {
    $raw = (& git -C $main worktree list --porcelain -z) -join "`n"
    $cur = $null
    foreach ($field in ($raw -split "`0")) {
        if ($field -like 'worktree *') { $cur = Get-Full $field.Substring(9) }
        elseif ($cur -ieq $wt -and $field -match '^locked(?: (?<r>[\s\S]*))?$') { return [string]$Matches['r'] }
    }
    return $null
}

# Claude Code locks an Agent-tool worktree ("claude agent agent-<id> (pid <n>)") for as long as
# the agent counts as alive, which includes any background task or Monitor it left running after
# its final report. Only those locks are ever released here; a lock with any other reason (one
# the owner set by hand) is respected. -Remove callers have already decided the run is over, so
# they release the lock outright; -Prune only releases it when the locking process is gone.
function Unlock-AgentWorktree([string]$wt, [bool]$OnlyIfStale) {
    $reason = Get-WorktreeLock $wt
    if ($null -eq $reason) { return $true }
    $one = ($reason -replace '\s+', ' ').Trim()
    if ($one -notmatch '^claude agent .*\(pid (?<pid>\d+)\)$') { return $false }
    # Windows reuses PIDs: a live process that is not Claude Code (claude.exe / node.exe) under the
    # lock's PID means the agent is gone (seen: an Intel graphics service holding a dead agent's PID).
    if ($OnlyIfStale) {
        $proc = Get-Process -Id ([int]$Matches['pid']) -ErrorAction SilentlyContinue
        if ($proc -and $proc.ProcessName -match '^(claude|node)$') { return $false }
    }
    if ((Invoke-Native { git -C $main worktree unlock $wt }) -ne 0) { return $false }
    Write-Host "note: released Claude agent lock on $wt ($one)"
    return $true
}

# Every reparse point (junction or symlink) under $wt, found without following any of them.
function Get-WorktreeLinks([string]$wt) {
    $found = New-Object System.Collections.Generic.List[string]
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($wt)
    while ($stack.Count) {
        $dir = $stack.Pop()
        # Fail closed: a folder that cannot be listed may hide a link git would delete through.
        # Only a folder that vanished mid-walk is skipped.
        try { $subs = [IO.Directory]::GetDirectories($dir) }
        catch [IO.DirectoryNotFoundException] { continue }
        catch { throw "cannot scan $dir for links, refusing to remove the worktree: $($_.Exception.Message)" }
        foreach ($d in $subs) {
            try { $attr = [IO.File]::GetAttributes($d) }
            catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { continue }
            if ($attr -band [IO.FileAttributes]::ReparsePoint) { $found.Add($d) } else { $stack.Push($d) }
        }
    }
    return $found
}

function Remove-Worktree([string]$wt, [bool]$StaleLockOnly = $false) {
    if ($wt -ieq $main) { throw 'refusing to remove the main checkout' }
    if (Test-Path -LiteralPath $wt) {
        if (-not (Unlock-AgentWorktree $wt $StaleLockOnly)) { throw "worktree is locked ($(Get-WorktreeLock $wt)): $wt" }
        $slot = $null
        if ($SlotPath) {
            $tLink = Join-Path $wt $SlotPath
            if (Test-Link $tLink) { $slot = Get-Full ((Get-Item -LiteralPath $tLink -Force).Target | Select-Object -First 1) }
        }
        Stop-WorktreeProcesses $wt $slot
        # Unlink EVERY junction/symlink in the worktree, not only the configured ones: the config
        # may have changed since -Link ran, and git would delete through a link it does not see
        # as one (#305 in shush). The walk never descends into a reparse point.
        foreach ($rel in $Junctions) { Remove-Link (Join-Path $wt $rel) }
        foreach ($l in @(Get-WorktreeLinks $wt)) { Remove-Link $l }
        $removed = $false
        for ($try = 1; $try -le 4 -and -not $removed; $try++) {
            if ((Invoke-Native { git -C $main worktree remove --force $wt }) -eq 0) { $removed = $true; break }
            Start-Sleep -Milliseconds (500 * $try)   # AV scanners and exiting processes release handles late
            Stop-WorktreeProcesses $wt $null
        }
        if (-not $removed) { throw "git worktree remove failed for $wt (files still in use?)" }
    }
    Clear-SlotLease $main $wt
    & git -C $main worktree prune
    Write-Output "removed: $wt"
}

if ($Remove) {
    if (-not $Path) { throw '-Remove needs -Path' }
    Remove-Worktree (Get-Full $Path)
    exit 0
}

# Remove leftover /issue worktrees (agent-* and issue-* under .claude/worktrees) whose work is
# safe elsewhere: no uncommitted changes, AND either every commit is on a remote branch or HEAD
# is part of a merged/closed PR. Worktrees touched in the last 2 hours are left alone, since a
# parallel runner may still be using them.
if ($Prune) {
    $root = Get-Full (Join-Path $main '.claude\worktrees')
    $list = @(& git -C $main worktree list --porcelain | Where-Object { $_ -like 'worktree *' } | ForEach-Object { Get-Full $_.Substring(9) })
    $kept = 0
    foreach ($wt in $list) {
        if (-not $wt.StartsWith("$root\", [StringComparison]::OrdinalIgnoreCase)) { continue }
        if ((Split-Path $wt -Leaf) -notmatch '^(agent-|issue-)') { continue }
        if (-not (Test-Path -LiteralPath $wt)) { continue }
        $gitDir = (Invoke-Quiet { git -C $wt rev-parse --absolute-git-dir })
        if ($LASTEXITCODE -ne 0 -or -not "$gitDir".Trim()) { $kept++; continue }   # fail closed: keep what git cannot read
        $stamp = @('logs\HEAD', 'HEAD') | ForEach-Object { Join-Path "$gitDir".Trim() $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if ($stamp -and ((Get-Date) - (Get-Item -LiteralPath $stamp).LastWriteTime).TotalHours -lt 2) { $kept++; continue }
        $dirty = @(Invoke-Quiet { git --no-optional-locks -C $wt status --porcelain --untracked-files=normal } | Where-Object { -not (Test-IgnoredDirty $_) })
        if ($LASTEXITCODE -ne 0 -or $dirty.Count -gt 0) { $kept++; continue }
        $unpushed = @(Invoke-Quiet { git -C $wt log HEAD --not --remotes --oneline })
        if ($LASTEXITCODE -ne 0) { $kept++; continue }
        $safe = $unpushed.Count -eq 0
        if (-not $safe) {
            $sha = (& git -C $wt rev-parse HEAD).Trim()
            # Filter in PowerShell, not --jq: Windows PowerShell 5.1 strips the inner double quotes
            # of a native argument, so a jq string literal reached gh as `select(.state != OPEN)` and
            # failed ("function not defined: OPEN/0"). Under 'Stop' that aborted the whole prune, and
            # every worktree after this one kept its build slot. A gh failure here means "keep it".
            # 'Continue' locally: a gh stderr notice must not throw when gh exits 0 with valid JSON.
            $closed = 0
            $oldEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            try {
                $json = (& gh pr list --state all --search $sha --json state 2>$null)
                if ($LASTEXITCODE -eq 0 -and $json) { $closed = @(($json | ConvertFrom-Json) | Where-Object { $_.state -ne 'OPEN' }).Count }
            } catch { $closed = 0 } finally { $ErrorActionPreference = $oldEap }
            $safe = $closed -gt 0
        }
        if ($safe) {
            try { Remove-Worktree $wt $true } catch { [Console]::Error.WriteLine("prune: could not remove ${wt}: $_"); $kept++ }
        } else { $kept++ }
    }
    Write-Output "prune: done ($kept kept)"
    exit 0
}

if ($Status) {
    if (-not $SlotPath) { exit 0 }   # no build slots configured: nothing to show (issue-next reads an empty list as "no warning")
    $pool = Get-PoolDir $main
    for ($k = 0; $k -lt $MaxSlots; $k++) {
        $holder = Read-Lease (Join-Path $pool "slot-$k.lease")
        $built = $WarmMarker -and (Test-Path -LiteralPath (Join-Path $pool "slot-$k\$WarmMarker"))
        $state = if (-not $holder) { 'free' } elseif (Test-Path -LiteralPath $holder) { "leased by $holder" } else { "stale (was $holder)" }
        Write-Output ("slot-{0}: {1}{2}" -f $k, $state, $(if ($built) { ', warm' } else { '' }))
    }
    exit 0
}

throw 'use -Create -Number N, -Link, -OwnDeps, -Remove -Path DIR, -Prune or -Status'
