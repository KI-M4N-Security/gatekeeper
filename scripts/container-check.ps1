param(
  [string]$Image = "python:3.10-alpine@sha256:8ca9f9d0f4df2af674092e7e9d79ce7985e783cecfe070f8ea850801b6520bf7",
  [string]$Volume = "skillgate-container-evidence"
)

# Reproducible local proof: the gate runs offline, from a read-only mount, in a
# no-network container. The canary run is expected to FAIL with exit code 2.
$ErrorActionPreference = "Stop"
$root = (Split-Path -Parent $PSScriptRoot).Replace('\', '/')

if (-not (docker image inspect $Image 2>$null)) {
  throw "Image not present. Pull it first: docker pull $Image"
}
docker volume create $Volume | Out-Null

function Invoke-Gate([string[]]$argv) {
  docker run --rm --network none `
    -e PYTHONDONTWRITEBYTECODE=1 `
    -v "$root`:/gate:ro" `
    -v "$Volume`:/tmp/evidence" `
    -w /gate $Image @argv
}

Write-Host "`n=== container: selftest (offline, read-only repo) ===" -ForegroundColor Cyan
Invoke-Gate @("python", "gate.py", "selftest")
if ($LASTEXITCODE -ne 0) { throw "selftest failed in container" }

Write-Host "`n=== container: check . ===" -ForegroundColor Cyan
Invoke-Gate @("python", "gate.py", "check", ".")
if ($LASTEXITCODE -ne 0) { throw "check failed in container" }

Write-Host "`n=== container: review contract ===" -ForegroundColor Cyan
Invoke-Gate @("python", "gate.py", "review", "fixtures/good/simple", "--log", "/tmp/evidence/evidence.jsonl")
if ($LASTEXITCODE -ne 0) { throw "review failed in container" }

Write-Host "`n=== container: SARIF import ===" -ForegroundColor Cyan
Invoke-Gate @("python", "gate.py", "attest", "fixtures/good/scanner-report.json", "--source", "example", "--format", "review")
if ($LASTEXITCODE -ne 0) { throw "attest failed in container" }

Write-Host "`n=== container: shareable receipt ===" -ForegroundColor Cyan
Invoke-Gate @("python", "gate.py", "receipt", "fixtures/good/simple", "--label", "example")
if ($LASTEXITCODE -ne 0) { throw "receipt failed in container" }

Write-Host "`n=== container: prove canary (expected FAIL / exit 2) ===" -ForegroundColor Cyan
Invoke-Gate @("python", "gate.py", "prove", "fixtures/bad/canary", "--log", "/tmp/evidence/evidence.jsonl")
if ($LASTEXITCODE -ne 2) { throw "expected prove exit 2, got $LASTEXITCODE" }

Write-Host "`n=== container: evidence chain ===" -ForegroundColor Cyan
Invoke-Gate @("python", "gate.py", "log", "verify", "--log", "/tmp/evidence/evidence.jsonl")
if ($LASTEXITCODE -ne 0) { throw "evidence chain failed in container" }

Write-Host "`n=== container: aggregate view ===" -ForegroundColor Cyan
Invoke-Gate @("python", "gate.py", "summary", "--log", "/tmp/evidence/evidence.jsonl", "--format", "markdown")
if ($LASTEXITCODE -ne 0) { throw "summary failed in container" }

Write-Host "`nContainer proof complete. Raw evidence stayed in the Docker volume '$Volume'." -ForegroundColor Green
