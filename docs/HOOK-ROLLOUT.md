# Pre-commit rollout — Bluepill (28 Nov 2026)

Bluepill is the second repo with the Skillgate hook. It is installed **locally
only**, in `.git/hooks/pre-commit`. No Bluepill file was modified, no commit
was made, and its dirty working tree is exactly as it was (31 changed/untracked
entries before and after).

## Why it is safe there

- Bluepill contains **no `SKILL.md` files**. The hook uses `check --staged`,
  which selects only staged files that are or live inside a skill folder.
  Running it produced `verdict: PASS  files: 0` — an honest no-op.
- Bluepill has roughly 60k files under `mobile/` plus `node_modules/` and
  `.netlify/` with binaries. A whole-repo scan would be slow and full of false
  positives. Staged-skill selection avoids all of that.
- There was **no previous pre-commit hook** in Bluepill, so nothing was
  overwritten. Bluepill's real gates remain its CI wiring audit and gitleaks
  checks; Skillgate does not replace them.
- Bluepill's `AGENTS.md` says commit and push only when Fran asks. No commit
  was attempted here. The hook was executed directly with Git's own bash to
  prove it runs.

## What changes when a skill is added

The moment someone stages a `SKILL.md` in Bluepill, the hook runs the same
deterministic rules as the Gatekeeper terminal and CI. An enforced finding
(file type, invisible character, prompt injection) blocks the commit; a warning
is printed but does not block. There is no restore of a skill file by the hook
— it never edits anything.

## Remove it

From the target repo root:

```powershell
python <path-to>\gate.py init-hook --action restore
```

If a previous hook was backed up at install time, it is restored from
`.bak`. Otherwise `.git/hooks/pre-commit` is removed. Nothing else is affected.

## Install command shape

```powershell
python <path-to>\gate.py init-hook --action apply --gate-path <absolute-path-to>\gate.py --policy <absolute-path-to>\policy.json
```

The absolute gate path is intentional for the pilot: a Bluepill clone on
another machine will need its own `--gate-path`, or the teams can agree on a
shared location. That is a Phase 2 packaging question, not a v0 blocker.
