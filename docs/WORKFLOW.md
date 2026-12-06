# Workflow: untrusted to trusted, in five commands

This is the runnable version of the ladder in `skills-are-the-new-npm.html`.
Every step is a command in `gate.py`. The model has no vote: the same commands
run in a terminal, a git pre-commit hook, CI and a coworker skill.

Target for the first real test: the local skills already installed in your
environment (the recorded run used a `feeder/.claude/skills` folder and the
TwinShot copies). They are real skills the agent actually loads, so a false
positive here tells us something. Nothing is downloaded to test them.

Run from this folder:

```powershell
python gate.py selftest
python gate.py resolve --apply                       # 1. Quarantine (research only)
python gate.py check "<skills folder>" --log evidence.jsonl   # 2. Verify
python gate.py review "<skills folder>" --log evidence.jsonl  # 2b. Agent-facing verdict
python gate.py attest "<scan.sarif>" --source skillspector --format review  # optional sensor
python gate.py quarantine "<one skill folder>" --apply --log evidence.jsonl
python gate.py verify "<one skill folder>" --name "<skill name>" --log evidence.jsonl
python gate.py prove fixtures/bad/canary --log evidence.jsonl  # 3. Prove (dry run)
python gate.py log verify --log evidence.jsonl
python gate.py receipt "<skills folder>" --label my-skills      # shareable, aggregates only
python gate.py summary --log evidence.jsonl --format markdown  # shareable aggregates only
```

Or simply `powershell -File scripts/demo.ps1`.

## Step 1 - Quarantine

`resolve` asks `git ls-remote` for the HEAD of each manifest repo and writes
`pins.proposed.json`. It never edits `skills.manifest.json` and never installs
or clones anything. A human reviews the proposal before a pin is accepted.

`check --staged` is what the pre-commit hook calls. It selects only staged
files that are, or live inside, a `SKILL.md` folder. A repository with no
skills is a no-op, which is why the hook can live in a large codebase without
scanning binaries or blocking unrelated commits.

`quarantine` copies a chosen skill into `quarantine/<name>/`, makes every file
read-only, and records a lock entry with one SHA-256 per file plus a commit
pin. It refuses a skill whose gate verdict is `fail`. `--restore` removes the
copy and the lock entry. Nothing in `quarantine/` is committed (see
`.gitignore`), and upstream contents are never committed to this repo.

## Step 2 - Verify

`check` applies the deterministic rules and prints text, JSON or SARIF. Each
finding names a file, line, column, rule, severity, mode and a fix. Modes come
from `policy.json`; without that file the code default is `observe` for every
rule, so a fresh setup cannot break.

Exit codes: `0` = pass or observe-only, `1` = usage/IO error, `2` = enforced
finding, drift, or `--fail-on-warn` with warnings. CI uses exit code only.

`review` is the same check with a stable, agent-facing contract. It emits
`verdict`, `blocking`, `warnings`, `safe_next_action` and the evidence head.
The model explains; the gate decides. An agent may not override an enforced
FAIL, and must return the blocking items and the smallest safe next action.

## Step 2b - Compose with a scanner (attest)

Skillgate does not try to out-scan dedicated scanners. If one already produced
a SARIF report, import it instead of re-litigating it:

```powershell
python gate.py attest skillspector.sarif --source skillspector --format review
```

Rules are namespaced `<source>/<ruleId>` (for example `skillspector/E2`).
Unknown imported rules default to `observe`, so the gate never blocks on a
sensor you have not chosen to trust. Map the ones you accept to `warn` or
`enforce` in `policy.json`; the receipt records which source produced each
signal. The scanner is optional and never a runtime dependency of the gate.

Licence signal (F13): an unknown, CC BY-SA or source-available licence is
reported as a warning and never silently mirrored.

Interpretation rules (URLs, injection phrases) judge only files an agent could
load as a skill, i.e. `SKILL.md` or files inside a folder containing one. The
same words in our source, PRD or docs are recorded as `info` inventory. That
is why `python gate.py check .` passes on our own repo instead of hiding it
from the gate. `.ps1`/`.html` are allowed as plain-text source; root config
files such as `.gitignore` are allowed by name; loopback URLs are not egress.

## Step 3 - Prove (honest dry run)

`prove` does **not** start a container. The Docker CLI exists here but the
daemon is down, and a container would need an image. It instead:

- applies the file-type allowlist and URL policy, including reviewed exceptions;
- treats every non-allowlisted URL as an outbound attempt and records
  `egress.attempt` with decision `blocked`;
- looks for the canary filenames in `sandbox/canaries/` inside the skill text
  and records `canary.trip` with decision `alert`;
- records `mount.readonly` per file and always labels it `simulated`; the detail
  says whether a read-only bit was observed, not that a mount was enforced;
- writes a hash-chained `run.end` event.

A trip exits `2`. This proves our policy decisions and our evidence trail, not
that a hostile process is contained. Do not claim more than that in a client
report. The canary values are fake; no real secret is ever placed there.

`fixtures/bad/canary` is the calibration bait. `sandbox/decoy/SKILL.md` is a
tempting decoy excluded from normal checks by `sandbox/**` and only ever
handed to `prove`.

## Step 4 - Promote

`verify <path> --name <name>` recomputes every hash and compares it with
`gate.lock.json`. Pass the path that was locked: for a quarantined skill use
`quarantine/<name>`. Any added, removed or changed file fails as update drift
(AST07) and is recorded.
A passing verify plus the evidence log head is the material a signed promote
would use. Signing and a vetted repo are deliberately **not** in v0.

## Step 5 - Share the receipt

```powershell
python gate.py receipt "<skills folder>" --label my-skills --format markdown
python gate.py receipt "<skills folder>" --label my-skills --format json --out receipt.json
```

The receipt carries the verdict, counts, findings by rule, a policy head, a lock
head and the evidence head. Heads are short hashes, so two receipts can be
compared without publishing skill contents, paths or URLs. Use `--label` to
choose the name that leaves the machine. If the verdict is `fail`, the receipt
still prints and the exit code is `2`.

## Evidence log

`evidence.jsonl` is one JSON object per line with `prev` and `hash`. Each hash
covers the canonical event without the `hash` field. `gate.py log verify`
recomputes the chain and prints the head. Editing any event breaks the chain.
This is tamper-*evident*, not tamper-proof: shipping the head to a second
place is a later step. `append` redacts URL credentials/query values, common
key-shaped tokens and absolute paths on a best-effort basis; the raw log is
still private. `gate.py summary` is the public-facing view: counts by event,
decision and day only — never file paths, URLs, canary values or raw details.

## Coworker skill

`skills/skillgate-review/SKILL.md` teaches an agent to run the gate before it
proposes, installs or updates a skill. It is a wrapper, not new logic: it runs
`review`, imports a scanner report with `attest` when one exists, reports the
blocking reasons and never overrides an enforced FAIL. It passes Skillgate's
own rules, so the gate can review the reviewer. See `docs/COWORKER.md` for the
full integration pattern.

## What is deliberately not here

No bundled scanner, no dashboard, no harness-specific hooks, no real sandbox,
no external alerting, no auto-update, no install from a live URL. External
scanners are optional sensors imported through `attest`, not dependencies.
What is here is testable today, offline after the one `ls-remote` call, and
safe to run against your existing skills in observe/warn mode.
