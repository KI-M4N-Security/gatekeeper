# Decisions made 28 Nov 2026

These extend the PRD's decision log. All six product choices were confirmed
before any code was written, so the build could stay small instead of
negotiating with itself.

| # | Decision | Consequence |
| - | -------- | ----------- |
| 1 | First workflow = the four-step ladder on our real local skills | `check` was tested on `feeder/.claude/skills`, not only on synthetic fixtures. Real false positives became real policy. |
| 2 | Enforcement = CLI + git pre-commit + CI template | One command, three call sites. The model has no vote. Hook installs only with `--apply` and has a backup. |
| 3 | Runtime = Python 3.10 stdlib, zero dependencies | This machine has 3.10 and no `uv`. No install step, works offline, under ten minutes. Contracts-first keeps a uv/3.12 or Rust port cheap. |
| 4 | Prove = dry run with canary evidence, no Docker | Docker CLI exists but the daemon is down. We record policy decisions and trips and say plainly that this is not a containment boundary. |
| 5 | Repo = local `git init` only | Nothing published until the raw-log and fixture question is reviewed. Public aggregates can come later. |
| 6 | Canary alerts = local log + console | No account, no token, no external service. True zero budget. |
| 7 | Public view = `summary` aggregates only | Counts by event, decision and day can be shared; raw paths, URLs and canary values cannot. |
| 8 | Licence = MIT by default | Zero-friction local tool. Change before release if a different licence is wanted. |
| 9 | Publish vehicle = sanitized orphan branch | Local history contains an early skill backup; the public branch starts from the clean tree instead. |
| 10 | Compose with scanners instead of competing | `attest` imports SARIF from stronger sensors (for example SkillSpector). The gate keeps the decision, lock and evidence; the scanner stays optional. Imported rules default to `observe`, so no sensor blocks without an explicit policy choice. |
| 11 | One agent-facing contract = `review` | Agents consume `verdict`, `blocking`, `warnings`, `safe_next_action` and the evidence head. The model may explain a finding but may not override an enforced FAIL. |

## Implementation decisions that came out of testing

- **Observe is the code default; `policy.json` is an opt-in.** Without the
  policy file every rule is `observe`, so a fresh setup cannot break work.
  The shipped opt-in enforces only file types, invisible characters and
  injection.
- **Interpretation rules apply to skill content.** An injection phrase in
  `gate.py`, in the PRD or in `docs/WORKFLOW.md` is a *description* of a rule,
  not an instruction to an agent. Those matches are recorded as `info` with
  mode `observe`; inside a folder containing `SKILL.md` they are `high` and
  enforced. This is why our own repo passes its own gate instead of being
  silently exempted.
- **`.ps1` and `.html` are plain-text source** on this Windows workflow and are
  allowed. Bytecode, archives, office files and binaries are still rejected.
- **Root config is not a skill payload.** `.gitignore` and similar root files
  are allowed by name via `allow_hidden_root`; hidden files inside a skill are
  still rejected.
- **Loopback is not egress.** `localhost`, `127.0.0.1` and `::1` are exempt
  from the remote-URL rule, so the TwinShot health check is not a false alarm.
- **Browser navigation URLs are allowlisted, not deleted.** LinkedIn and Maps
  URLs in the TwinShot skills are operational targets for Claude-in-Chrome.
  `policy.json` records a per-skill, per-host exception with reason, approver
  and date; the gate still emits an `info` event for each so the decision stays
  visible. Only genuinely over-budget descriptions were edited.
- **The hook checks staged skill files only.** This lets it sit in a large
  repository (Bluepill has ~60k files under `mobile/`) without scanning
  binaries or blocking unrelated commits.
- **CI actions are pinned by SHA**, following the PRD's "every dependency
  pinned" rule even in the zero-dependency path.

## Still open (deliberately)

Standalone vs Bluepill module (standalone first, contracts shared), product
name and domain, signing, dashboard, harness adapters, real sandbox, external
alerts, pricing. None of these block the working v0.
