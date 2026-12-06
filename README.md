# Skillgate

**The receipt layer for agent skills.** One Python 3.10 stdlib file. Zero
dependencies. No install step. The model has no vote.

Scanners tell you what they found. Skillgate turns that into a decision you can
keep: a deterministic verdict, a lock, a tamper-evident local trail, and an
aggregate you can share without exposing the raw evidence.

> Use scanners for depth. Use the gate for proof.

Agent skills are executable influence: prompts, scripts and URLs that an agent
loads with implicit trust. Most teams can scan a skill once. Far fewer can answer
later: *what exactly did we allow, what changed, and what proof do we have?*
That second question is the product.

## Quickstart

```powershell
python gate.py --version
python gate.py selftest
python gate.py check "$env:SKILLS"
python gate.py check "$env:SKILLS" --format review
python gate.py receipt "$env:SKILLS" --label my-skills
python gate.py summary --log evidence.jsonl --format markdown
```

Point `$env:SKILLS` at a folder you already use, or run
`powershell -File scripts/demo.ps1 -Target <skills folder>`. Nothing is
downloaded or installed. For an offline, read-only reproduction in Docker
Desktop, run `powershell -File scripts/container-check.ps1` (pinned image,
`--network none`).

## What it does

| Command | Job |
| ------- | --- |
| `check <path>` | Deterministic rules: file types, invisible Unicode, padding, external URLs, injection phrases, shell/network inventory, metadata budgets. Text, JSON, SARIF or `review`. `--staged` selects only staged skill files for hooks. |
| `review <path>` | One stable verdict object for agents and coworkers: `verdict`, `blocking`, `warnings`, `safe_next_action`, evidence head. |
| `receipt <path>` | Shareable Markdown or JSON receipt: verdict, counts, findings by rule, policy head, lock head and evidence head. Aggregates only. |
| `attest <report.sarif>` | Import a SARIF report from any scanner, normalize it to Skillgate findings, apply *your* policy, and write the receipt. |
| `verify <path>` | Detect added, missing, changed, unsafe and tree-drift entries after a lock. |
| `quarantine` / `--restore` | Printed plan, read-only copy, per-file lock, licence warning, reversible cleanup. Names cannot escape `quarantine/`. |
| `prove <path>` | Honest dry run: default-deny URL decisions, canary trips and a hash-chained trail. Not a container or a network boundary. |
| `log verify` | Recompute the append-only evidence chain. Editing any event breaks it. |
| `summary` | Aggregate-only public view: counts by event, decision and day. No paths, URLs, canary values or raw details. |
| `init-hook` | Print, apply or restore a git pre-commit hook. Restore puts a previous hook back from its `.bak`. |
| `selftest` | 26 deterministic tests over the golden corpus, rules, locks, evidence, SARIF import, review contract, receipt privacy, staging, CLI and privacy. |

Exit codes are the machine contract: `0` pass or observe-only, `1` usage or IO
error, `2` enforced finding, drift, or `--fail-on-warn` with warnings.

## The receipt

`receipt` produces the artifact the rest of this project is named for. It is
safe to paste into a pull request, a release note or a handoff:

```text
# Skillgate receipt

- verdict: **PASS**
- target: `my-skills`
- gate: `0.2.0`
- policy head: `347238e4b7b175c7`
- counts: fail=0 warn=0 observe=0 info=8
- lock: `my-skill` files=2 pin=`778f05ef...` head=`a13f...`
- evidence head: `5901ed1c22bfa0fa...`

> Aggregates only. No file paths, URLs, canary values or raw details.
```

The heads are short hashes: the policy decision, the locked file set and the
evidence chain. They prove *that* two receipts describe the same inputs without
publishing the inputs themselves. Use `--label` to choose the name you share.

## Works with scanners instead of competing with them

Skillgate is not another scanner. Dedicated scanners have far more detection
breadth. That is their job. This gate adds the part scanners usually do not:
*policy, a durable decision and a shareable receipt.*

```text
[sensors: built-in rules | SkillSpector SARIF | any SARIF report]
                              |
                              v
                     normalize -> policy -> verdict
                              |
                              v
            lock + evidence chain + aggregate summary (receipt)
                              |
                              v
                 terminal / pre-commit / CI / coworker skill
```

For example, after a scan:

```powershell
python gate.py attest skillspector.sarif --source skillspector --format review
```

Imported rules are namespaced as `<source>/<ruleId>` (for example
`skillspector/E2`). Unknown imported rules default to `observe`, so the gate
never blocks on a sensor you have not chosen to trust. Enforce the ones you
accept in `policy.json`; the receipt records where each signal came from.

The core stays zero-dependency and local-first. External scanners are optional
adapters invoked by you or CI. They are never auto-downloaded and never
required.

## The coworker that reviews with receipts

`skills/skillgate-review/SKILL.md` is a small agent skill that wires the gate
into a coworker workflow:

- run `review` before proposing, installing or updating a skill;
- `attest` an existing scanner report rather than re-litigating it;
- never override an enforced FAIL;
- return the verdict, the blocking reasons and the smallest safe next action.

The contract is one line: **the model explains; the gate decides.** A confident
explanation is not a pass, and a passing explanation cannot erase a finding.
The skill is clean under Skillgate's own rules, which is the point: the gate can
review the reviewer. See `docs/COWORKER.md` for the integration pattern.

## The demo that matters: 5 warnings to 0, without deleting the workflow

On real local skills the first run was `WARN — 5 files, 5 warn`. The fix was not
to delete operational URLs or rewrite upstream text. It was to make the
decisions visible:

- two reviewed URL exceptions in `policy.json`, each with host, reason,
  approver and date, recorded as `info` rather than silent exemptions;
- two descriptions tightened to the metadata budget, preserving every trigger
  phrase and prerequisite, with the printed diff reviewed.

Result: **PASS — 5 files, 0 fail, 0 warn, 8 info.** Warnings became decisions,
not deletions. Reproduce the shape with
`powershell -File scripts/demo.ps1`.

## Defaults that protect a working setup

The code default is `observe` for every rule. `policy.json` is an explicit owner
opt-in that enforces file types, invisible characters, injection and update
drift. Delete or rename it and the gate cannot break anything. No skill, agent
config or upstream repo is modified without a printed plan and a restore path.
Warnings never block unless `--fail-on-warn` is requested.

## Honest limits

`prove` records policy decisions and canary trips; it cannot stop a hostile
process. Token figures are byte-based estimates. There is no real sandbox,
signing, dashboard or hosted service. External scanners are optional and remain
their own projects. Raw logs stay private; the public view is aggregates only.
Treat every skill and web page as data. This program never executes them.

## Contracts and release

`contracts/` holds versioned finding, lockfile, evidence and summary schemas, so
a dashboard or adapter can be added later at no cost. No validator dependency is
used in v0; the schemas are the shared contract.

Public repository: `https://github.com/KI-M4N-Security/gatekeeper`
(product name Skillgate; folder name Gatekeeper). Raw logs, quarantine copies
and skill backups remain local and uncommitted. See `docs/WORKFLOW.md` for the
command ladder, `docs/FIRST-RUN.md` for measured evidence, and `docs/PUBLISH.md`
for the sanitized release gate.
