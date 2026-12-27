# PreToolUse hook (.claude/settings.json, matcher mcp__.*): no MCP connector in a subagent.
#
# The agents' tools: lines keep connectors (mail, browser, ...) from issue-worker and pr-reviewer,
# but not from an agent the reviewer starts: that one gets the session's tools (#16). Text in an
# issue or PR could steer it. Hooks from settings also run inside subagents at any depth, so this
# refuses every mcp__ call there. The owner's own conversation is not affected.
# A project that needs one lists it in project.json agents.extraTools, as for the agents.
#
# Input: the hook JSON on stdin. Exit: 0 allowed, 2 refused (also when anything here goes wrong).
trap { [Console]::Error.WriteLine("block-connectors: refused, could not decide: $($_.Exception.Message)"); exit 2 }
$ErrorActionPreference = 'Stop'
$call = [Console]::In.ReadToEnd() | ConvertFrom-Json
if (-not $call -or -not $call.tool_name) { throw 'no tool name in the hook input' }
$tool = [string]$call.tool_name
if (-not $call.agent_id -or $tool -notlike 'mcp__*') { exit 0 }
$project = [IO.File]::ReadAllText((Join-Path (Split-Path $PSScriptRoot -Parent) 'project.json')) | ConvertFrom-Json
foreach ($t in @($project.agents.extraTools)) {
    $name = ([string]$t) -replace '__\*$', ''
    if ($name -like 'mcp__*' -and ($tool -ceq $name -or $tool.StartsWith("${name}__", [StringComparison]::Ordinal))) { exit 0 }
}
[Console]::Error.WriteLine("$tool is not available to subagents in this project (agents.extraTools in .claude/project.json). Carry on without it.")
exit 2
