param(
  [string]$Target = $env:SKILLGATE_TARGET
)

# End-to-end demo of the four-step ladder. Safe to re-run: quarantine and
# evidence output are ignored by git and can be removed with --restore.
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$ErrorActionPreference = "Stop"
if ([string]::IsNullOrWhiteSpace($Target)) { $Target = Join-Path $root "fixtures\good\simple" }

function Step([string]$title) { Write-Host "`n=== $title ===" -ForegroundColor Cyan }
function Run([string[]]$argv) {
  Write-Host "> python $($argv -join ' ')" -ForegroundColor DarkGray
  & python @argv
  Write-Host "(exit $LASTEXITCODE)" -ForegroundColor DarkGray
}

Step "0. Golden corpus and unit tests"
Run @("gate.py", "selftest")
if ($LASTEXITCODE -ne 0) { throw "selftest failed" }

Step "1. Quarantine research - resolve manifest commits (no installs)"
Run @("gate.py", "resolve", "--apply")

Step "2. Verify - check the real local skills"
if (Test-Path $Target) {
  Run @("gate.py", "check", $Target, "--log", "evidence.jsonl")
} else {
  Write-Host "target not found, using the benign fixture instead: $Target"
  Run @("gate.py", "check", "fixtures/good/simple", "--log", "evidence.jsonl")
}

Step "2b. Quarantine one skill read-only and lock every file"
$sample = Get-ChildItem -Directory -Path $Target -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $sample) { $sample = Get-Item "fixtures/good/simple" }
$qdir = Join-Path $root "quarantine\$($sample.Name)"
if (Test-Path $qdir) { Run @("gate.py", "quarantine", $sample.Name, "--restore") }
Run @("gate.py", "quarantine", $sample.FullName, "--apply", "--log", "evidence.jsonl")
if ($LASTEXITCODE -eq 0) {
  Run @("gate.py", "verify", $qdir, "--name", $sample.Name, "--log", "evidence.jsonl")
}

Step "3. Prove - dry run with canary and default-deny (expected FAIL)"
Run @("gate.py", "prove", "fixtures/bad/canary", "--log", "evidence.jsonl")

Step "4. Evidence chain"
Run @("gate.py", "log", "verify", "--log", "evidence.jsonl")
if ($LASTEXITCODE -ne 0) { throw "evidence chain did not verify" }

Write-Host "`nDemo complete. Raw events are in evidence.jsonl (private, git-ignored)." -ForegroundColor Green
Write-Host "To undo the quarantined copy: python gate.py quarantine <name> --restore" -ForegroundColor Green
