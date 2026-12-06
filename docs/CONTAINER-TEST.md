# Container test — local, offline, reproducible

Docker Desktop is not required to use Skillgate. It is useful for one claim:
the gate runs with **no network** from a **read-only** copy of the repo, on a
fresh Python 3.10 runtime.

## One-time pull

The script pins the image by digest, so the runtime is reproducible:

```powershell
docker pull python:3.10-alpine@sha256:8ca9f9d0f4df2af674092e7e9d79ce7985e783cecfe070f8ea850801b6520bf7
```

## Run

```powershell
powershell -File scripts/container-check.ps1
```

The script runs, in order:

1. `gate.py selftest` — 26 tests, with the git-dependent staged-selection test
   skipped inside the minimal image (it runs locally where git exists).
2. `gate.py check .` — same PASS verdict as the terminal.
3. `gate.py review` — the agent-facing verdict contract.
4. `gate.py attest` — a synthetic SARIF report normalized through policy.
5. `gate.py receipt` — aggregate-only Markdown receipt.
6. `gate.py prove fixtures/bad/canary --log /tmp/evidence/evidence.jsonl` —
   expected `FAIL` and exit code `2`.
7. `gate.py log verify` — hash chain passes in the container.
8. `gate.py summary --format markdown` — aggregate-only output.

Every run uses `--network none` and mounts this repo as `/gate:ro`. Raw
evidence lives in a Docker volume, not in the repository.

## What this proves

- Zero Python dependencies: a bare Python 3.10 image is enough.
- Offline operation: no network is available to the container.
- Read-only compatibility: the repo mount is read-only; only `/tmp/evidence`
  is writable.
- Determinism: the same verdicts appear in the terminal and in the container.

## What this does not prove

This container runs **the gate**, not an untrusted skill. It does not turn
`prove` into a real skill sandbox. The canary trip is still a policy decision
recorded as evidence. A skill-execution sandbox with a read-only mount and
enforced egress remains a later phase.
