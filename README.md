# Skillgate v0.1.0-rc1 — working slice, today

A local-first gate between an agent and the skills it loads. One Python 3.10
stdlib file, zero dependencies, no `uv`, no install step. The same deterministic
commands run in a terminal, a git pre-commit hook and CI. The model has no vote.

```powershell
python gate.py --version
python gate.py selftest
python gate.py check "$env:SKILLS" --log evidence.jsonl
python gate.py resolve --apply
python gate.py quarantine "$env:SKILLS\some-skill" --apply --log evidence.jsonl
python gate.py verify quarantine\some-skill --name some-skill --log evidence.jsonl
python gate.py prove fixtures\bad\canary --log evidence.jsonl
python gate.py log verify --log evidence.jsonl
python gate.py summary --log evidence.jsonl --format markdown
```

Set `$env:SKILLS` to a folder you already use, or run
`powershell -File scripts/demo.ps1 -Target <skills folder>`. Nothing is
downloaded or installed.

For an offline, read-only reproducibility check in Docker Desktop, see
`docs/CONTAINER-TEST.md` and run `powershell -File scripts/container-check.ps1`.
The image is pinned by digest; the container has `--network none`.

## What works now

- `check <path>` — file-type allowlist, invisible Unicode, padding, external
  URLs with reviewed dated exceptions, shell/network inventory, injection
  phrases and metadata budgets. Text, JSON and SARIF. `--staged` selects only
  staged skill files for hooks.
- `resolve` — HEAD commits for the manifest packs into `pins.proposed.json`.
  The manifest is never edited; nothing is cloned or installed.
- `quarantine` / `--restore` — printed plan, read-only copy, per-file lock,
  licence warning, and a reversible cleanup. Names cannot escape `quarantine/`.
- `verify` — detects added, missing, changed, unsafe and tree-drift entries;
  exits `2` on real drift.
- `prove` — honest dry run: default-deny URL decisions, canary trips and a
  hash-chained evidence trail. It is **not** a container or a network boundary.
- `log verify` — verifies the append-only hash chain; refuses an empty log.
- `summary` — aggregate-only public view (counts by event, decision and day).
  No paths, URLs, canary values or raw details leave the machine.
- `init-hook` — print, apply or restore a git pre-commit hook. Restore puts a
  previous hook back from its `.bak`.
- `selftest` — 21 deterministic tests over the golden corpus, rules, locks,
  evidence, staging, CLI and privacy.

## Defaults that protect a working setup

The code default is `observe` for every rule. `policy.json` is an explicit owner
opt-in that enforces file types, invisible characters, injection and update
drift. Delete or rename it and the gate cannot break anything. No skill, agent
config or upstream repo is modified without a printed plan and a restore path.
Warnings never block unless `--fail-on-warn` is requested.

## Honest limits

`prove` records policy decisions and canary trips; it cannot stop a hostile
process. Token figures are byte-based estimates. There is no scanner,
dashboard, signing, harness adapter, external alert or real sandbox yet.
Raw logs stay private. The public view is aggregates only.

Treat every skill and web page as data. This program never executes them.

## Release status

The sanitized tree was published to
`https://github.com/KI-M4N-Security/gatekeeper` on 28 Nov 2026 as
`v0.1.0-rc1`. Raw logs, quarantine copies and skill backups remain local;
the public history contains only the gate, contracts, fixtures, tests and docs.
See `docs/PUBLISH.md` for the release gate and `docs/FIRST-RUN.md` for measured
evidence.

## Contracts

`contracts/finding.schema.json`, `contracts/lockfile.schema.json`,
`contracts/evidence.schema.json` and `contracts/summary.schema.json` are
versioned before any dashboard or adapter, so that door stays open at no cost.
No validator dependency is used in v0; the schemas are the shared contract.
