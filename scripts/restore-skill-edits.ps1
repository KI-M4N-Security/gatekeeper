# Restore the two original skill descriptions from 2026-11-28.
# Use only if the shortened triggers change how the agent activates the skill.
# This restores whole SKILL.md files from the dated backup; nothing else is touched.
param(
  [string]$Target = $env:SKILLGATE_TARGET
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$backup = Join-Path $root "backups\2026-11-28\feeder"
if ([string]::IsNullOrWhiteSpace($Target)) {
  throw "Set SKILLGATE_TARGET to the skills folder before restoring."
}

foreach ($name in @("cazador-linkedin", "descubridor-directorios")) {
  $from = Join-Path $backup "$name\SKILL.md"
  $to = Join-Path $target "$name\SKILL.md"
  if (-not (Test-Path $from)) { throw "backup missing: $from" }
  Copy-Item $from $to -Force
  Write-Host "restored $name"
}
Write-Host "Done. Re-run: python gate.py check '$target'"
