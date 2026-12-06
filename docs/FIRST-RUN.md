# First run — 28 Nov 2026

Evidence that this is a working solution, not a plan. Reproduce with
`powershell -File scripts/demo.ps1` from the repo root; point `-Target` at a real
skills folder on your machine.

| Step | Command | Result |
| ---- | ------- | ------ |
| Tests | `python gate.py selftest` | 26 tests OK: golden corpus, observe-default, override, CLI policy string, loopback exemption, SARIF shape, SARIF import/policy/dedupe, safe imported-rule default, review contract, receipt privacy, hidden Unicode, binary/hidden files, context rules, licence signals, hash-chain + tamper, lock drift, added/missing/unsafe drift, traversal rejection, redaction, empty-log failure, aggregate privacy, canary trip, staged selection, explicit lock CLI. |
| Quarantine research | `python gate.py resolve --apply` | 10 of 10 manifest HEADs resolved (no clones, no installs, manifest untouched) into `pins.proposed.json`. |
| Verify (real skills) | `python gate.py check <skills folder> --log evidence.jsonl` | First run: WARN — 5 files, 5 warn. After review: **PASS — 5 files, 0 fail, 0 warn, 8 info.** |
| Quarantine | `python gate.py quarantine <one skill> --apply` | Copied read-only, 2 files hashed, pin `778f05ef13382bc324ea95f06bf11c9328119534`, licence `UNKNOWN` warning printed. |
| Verify lock | `python gate.py verify quarantine/<name> --name <name>` | PASS — all file hashes and pin match. |
| Prove | `python gate.py prove fixtures/bad/canary --log evidence.jsonl` | FAIL as designed: `canary.trip`, `egress.attempt` (blocked), `run.end` recorded. |
| Evidence | `python gate.py log verify --log evidence.jsonl` | PASS — 8 events, head `5901ed1c22bfa0fa199cb35387865fbeda987b489aee2b4f28976053f8ba2c36`. |
| Ourselves | `python gate.py check .` | PASS — 0 fail, 0 warn. Our repo follows the rules it enforces; file/info counts move as docs grow. |
| Hook | `git commit --allow-empty` | First attempt was **blocked** by the pre-commit hook after it found a real CLI bug (`--policy` string). Bug fixed with a regression test; next commit passed with the gate's `PASS` line printed. |
| Drift | quarantine `fixtures/good/simple`, edit the locked copy, `verify quarantine/simple --name simple` | `FAIL (update drift / AST07) — changed: SKILL.md`. Cleaned up with `--restore`. |
| Manifest | inspect `skills.manifest.json` | All 10 `pin` values are still `null`; the proposal lives in git-ignored `pins.proposed.json`. Nothing was installed. |
| Container | `powershell -File scripts/container-check.ps1` | PASS: pinned Python 3.10 image, `--network none`, read-only repo mount; `selftest`, `check .`, expected `prove` FAIL (exit 2), `log verify` and `summary` all reproduced. |

## Follow-up: warnings 5 to 0 (same day)

| Change | Where | Result |
| ------ | ----- | ------ |
| Reviewed URL exceptions | `policy.json` → `url_allowlist`, two entries with host, reason, approver and date | The three LinkedIn/Maps URLs stay in the skills because they are Chrome navigation targets, not fetch-and-run payloads. They are recorded as `info` with an explicit reason, never as silent exemptions. |
| Shorter descriptions | `cazador-linkedin/SKILL.md` 535 → 351 chars; `descubridor-directorios/SKILL.md` 423 → 331 chars | All original trigger phrases and prerequisites preserved. Only the frontmatter line changed; the printed diff was reviewed. |
| Re-check | real skills folder | **PASS — 5 files, 0 fail, 0 warn, 8 info.** |

Original descriptions are in `backups/2026-11-28/feeder/`. Restore with
`powershell -File scripts/restore-skill-edits.ps1` on the machine where those
skills live. Only the local copies were edited; older TwinShot copies differ
and were left untouched.

## Hardening pass after the first review

The first publish review found honest gaps and closed them locally:

- `verify` now scans the real target, so an added file can no longer hide;
  missing files are drift, not a crash.
- `quarantine --name` rejects traversal and absolute paths.
- `init-hook --restore` restores a previous hook from `.bak`.
- Evidence redacts URL credentials/query values, common key-shaped tokens and
  absolute paths; empty logs fail verification.
- `summary` exports counts only, so aggregate data can be shared safely.
- `prove` honours reviewed URL exceptions and no longer claims a verified
  read-only mount.
- Locking and quarantine copying skip the same excluded paths that `check`
  skips.

## Update: scanner composition and the review contract (6 Dec 2026)

The measured baseline above did not change. This release adds the composition
layer, verified on synthetic input:

| Check | Command | Result |
| ----- | ------- | ------ |
| Review contract | `python gate.py review fixtures/good/simple` | PASS JSON with `schema`, `verdict`, `safe_next_action`, counts and empty `blocking`. |
| Enforced review | `python gate.py check fixtures/bad/injection --format review` | FAIL with the real `prompt-injection` findings in `blocking`; exit `2`. |
| Scanner import | `python gate.py attest <synthetic.sarif> --source skillspector` | PASS in observe mode; imported rules namespaced `skillspector/*`. |
| Imported enforcement | same report with `--mode enforce` | FAIL; exit `2`. This proves opt-in control, not that a live SkillSpector scan was run. |
| Coworker skill | `python gate.py check skills/skillgate-review` | PASS; 0 fail, 0 warn. The gate can review the reviewer. |
| Receipt | `python gate.py receipt fixtures/good/simple --label demo` | PASS Markdown with policy head and counts; no paths or raw findings. |

The SARIF fixture is hand-written. No third-party scanner was installed or run
for this release, and none is bundled.

## What this proves and what it does not

Proven: the gate runs deterministically on real installed skills, reports
readable findings with file and line, refuses a failing skill at quarantine,
detects update drift, trips on a canary, and produces a tamper-evident chain.
All of it works with no installed dependencies and no model judgement.

Not proven: containment. `prove` is a dry run; no container was started and no
egress was actually blocked by a network control. Token figures are rough byte
estimates, not harness measurements. No scanner, dashboard, signing or external
alert is part of this run. Do not present this as a completed security product;
present it as the working core with a measured baseline.

## Where the story points next

The real 5 → 0 result is the demo: warnings became decisions, not deletions.
`docs/PUBLISH.md` turns that into a release gate: sanitized history,
aggregate-only sharing, and one other repo wearing the hook before any
dashboard or adapter work.
