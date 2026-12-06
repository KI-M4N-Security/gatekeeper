# Contributing to Skillgate

Thanks for helping. This project is deliberately small: one Python 3.10 stdlib
file, zero dependencies, local-first, observe-by-default. Please keep it that
way.

## The ground rules

- **No new dependencies.** Standard library only, Python 3.10 compatible.
- **No network at test time.** Tests, fixtures and the gate itself must run
  offline.
- **Observe by default.** A new rule must not block anyone until an owner
  opts in through `policy.json` or an explicit `--mode`.
- **Never execute a skill.** Treat skill text and fetched pages as data.
- **Never weaken an escape hatch.** Every destructive or state-changing action
  needs a printed plan and a restore path.
- **Small, tested diffs.** A rule change comes with a synthetic fixture and a
  golden expected verdict.

## Before you open a pull request

```powershell
python gate.py selftest
python gate.py check .
```

Both must be green. `selftest` runs the unit tests and the golden corpus;
`check .` proves the repo follows the rules it enforces.

## Privacy: fixtures only

This is the most important rule. Do **not** commit:

- real installed skill contents, client work or personal prompts;
- secrets, tokens, keys, cookies, `.env` values or live credentials;
- raw `evidence.jsonl`, `gate.lock.json`, `pins.proposed.json` or logs;
- `quarantine/` copies, `backups/` or anything from `sandbox/runs/`;
- absolute paths, usernames, hostnames or internal URLs.

Use hand-written, obviously synthetic fixtures. If a finding needs a canary
value, use a fake one that cannot be mistaken for a live credential.

## Adding a rule

1. Pick a stable rule id and a default mode (`observe` unless there is a strong
   reason).
2. Add the smallest deterministic check. Prefer a compiled regex or a simple
   structural test over heuristics.
3. Add a synthetic fixture under `fixtures/bad/<case>/` and, when useful, a
   passing neighbour under `fixtures/good/<case>/`.
4. Add the golden verdict and a focused unit test.
5. Document the rule and its fix text in the same change.

## Importing a scanner

`attest` normalizes SARIF into Skillgate findings. Imported rules are namespaced
`<source>/<ruleId>` and default to `observe`. Do not add a scanner as a runtime
dependency; keep it an optional sensor that a user or CI invokes.

## Style

- Clear names over clever ones.
- Explain *why* in comments, not *what*.
- Keep the public message honest. If something is a dry run, say so.
- No marketing claims that the code does not support.

By contributing you agree that your work is licensed under the repository's
`LICENSE`.
