# Publish plan — executed 28 Nov 2026; updated 6 Dec 2026

This was the release gate, not a release announcement. `v0.1.0-rc1` is public at
`KI-M4N-Security/gatekeeper`; `v0.2.0` adds the receipt-layer composition. Every
release is built from the clean tree, never from local `master` history.

## The position

Skillgate is not "another scanner". It is the **receipt layer** for agent
skills: a deterministic gate between an agent and whatever it is about to load,
with a printed reason, a lock, a tamper-evident local trail and an aggregate you
can share without exposing the raw evidence.

One sentence for the README/landing page:

> Skillgate turns an untrusted agent skill into a reviewed, locked, provable
> input — with zero dependencies, observe-by-default, and no model vote.

The striking demo is the before/after that already happened on a real workflow:
5 warnings → 0, without deleting the operational URLs and without editing
upstream skill text beyond a reviewed description diff. That is a better story
than a synthetic clean bill of health.

## Release gates, in order

1. **Local correctness** — `python gate.py selftest` must be green (26 tests),
   and `python gate.py check .` must be `PASS` with `warn=0`. CI must run both.
2. **Privacy** — raw `evidence.jsonl`, `quarantine/`, `backups/`,
   `pins.proposed.json` and `gate.lock.json` must be ignored and untracked.
   `python gate.py summary --log evidence.jsonl` must contain counts only.
3. **History** — original skill backups were committed in an earlier local
   commit. They are now removed from the tree, but local `master` history still
   contains them. The published `main` was built from a sanitized root commit
   and merged with the repo's original LICENSE-only commit, so no skill backup
   ever entered the public history. Re-create that root after any further commit:

   ```powershell
   $tree = git write-tree
   $commit = git commit-tree $tree -m "release: Skillgate 0.1.0-rc1 (sanitized tree)"
   git branch -f public-ready $commit
   ```

   Then publish **that** branch. Do not rewrite or push `master` as-is.
   For a follow-up release, build a sanitized commit whose parent is the
   currently published `main`; this keeps public history linear and still
   excludes `master`:

   ```powershell
   git add -A
   $tree = git write-tree
   $parent = git rev-parse origin/main
   $commit = git commit-tree $tree -p $parent -m "release: Skillgate 0.2.0 (sanitized tree)"
   git branch -f public-ready $commit
   git push origin public-ready:main
   git tag v0.2.0 $commit
   git push origin v0.2.0
   ```

   Before `git add -A`, confirm that no raw log, lock, quarantine copy, backup or
   installed skill is present. `git status --ignored` is the check.
4. **Canaries** — every file in `sandbox/canaries/` must be obviously fake.
   No real secret, token or private key alike may ever enter that folder.
5. **Identity** — product name is Skillgate; repository/folder name may remain
   Gatekeeper. `LICENSE` is MIT by default and can be changed before release.
   Contract `$id`s still use `skillgate.local` until a domain is chosen; that
   is acceptable for v0 but should be replaced before a stable v1.
6. **Tag** — `v0.1.0-rc1` was created on the published merge commit and pushed
   as a tag. No skill contents are in the tagged tree.

## What to publish

- `gate.py` — the whole implementation, one stdlib file.
- `README.md`, `docs/WORKFLOW.md`, `docs/FIRST-RUN.md`, `docs/PUBLISH.md`,
  `docs/HOOK-ROLLOUT.md`, `docs/COWORKER.md`, `CONTRIBUTING.md`.
- `contracts/` — finding, lockfile, evidence and summary schemas.
- `skills/skillgate-review/SKILL.md` — the coworker wrapper (dogfooding).
- `.github/ISSUE_TEMPLATE/` and `.github/pull_request_template.md` — the
  synthetic-fixtures-only privacy rule at the point of contribution.
- `fixtures/` — hand-written synthetic corpus and golden verdicts.
- `tests/`, `.github/workflows/gate.yml`, `scripts/demo.ps1`,
  `scripts/container-check.ps1`, `docs/CONTAINER-TEST.md`, `LICENSE`,
  `SECURITY.md`, `CHANGELOG.md`.
- `policy.json` — the owner opt-in, with dated URL exceptions. Review whether
  to keep the two real-host exceptions in the public policy or replace them
  with generic examples; the code path is the same either way.

## What must not be published

- `evidence.jsonl`, raw logs, `gate.lock.json`, `gate.lock.json.bak`,
  `pins.proposed.json`.
- `quarantine/**`, `backups/**`, any installed skill contents.
- Absolute Windows paths, usernames, client names or internal URLs in docs and
  hook examples.
- Canary values that look like live credentials.

## Suggested launch sequence

1. Publish the sanitized orphan branch as a public repo, README first.
2. Put `docs/FIRST-RUN.md` in the release notes as measured evidence, with the
   explicit "dry run, not containment" caveat kept intact.
3. Add a 90-second terminal GIF: `selftest` → real `check` → `prove` trip →
   `log verify` → `summary`. No dashboard needed; the receipts are the product.
4. Invite one other repo to install the hook. Bluepill is already the pilot and
   is an honest no-op there because it has no skills.
5. Only after that, consider packaging (`pyproject.toml`), a public aggregate
   page fed by `summary`, and harness adapters.

## Why this is enough for a first release

The MVP promise was never "secure everything". It was: make the trust step
visible, deterministic, reversible and cheap enough that nobody needs to argue
with a model about it. The local slice already does that. Publishing the
sanitized tree plus the aggregate exporter is a credible v0; signing, a real
sandbox and a dashboard can be earned later.
