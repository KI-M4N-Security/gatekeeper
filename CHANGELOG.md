# Changelog

## 0.2.0 — 6 Dec 2026

The receipt layer, composed with scanners.

### Added

- `review` command and `check --format review`: one stable, agent-facing verdict
  object (`verdict`, `blocking`, `warnings`, `safe_next_action`, evidence head).
  The model explains; the gate decides.
- `attest` command: imports a SARIF 2.1.0 report from any scanner, normalizes
  findings into the Skillgate schema, applies local policy and writes the
  receipt. Imported rules are namespaced `<source>/<ruleId>` and default to
  `observe`, so an untrusted sensor cannot block by accident.
- `receipt` command: shareable Markdown or JSON artifact with verdict, counts,
  findings by rule, policy head, lock head and evidence head. Aggregates only;
  `--label` chooses the published name.
- `skills/skillgate-review/SKILL.md`: a coworker skill that runs the gate before
  proposing, installing or updating a skill, imports scanner reports when
  present, and never overrides an enforced FAIL.
- `docs/COWORKER.md`: the model-explains/gate-decides integration pattern.
- `CONTRIBUTING.md`, issue templates and a pull-request checklist with an
  explicit synthetic-fixtures-only privacy rule.
- Tests for SARIF normalization/deduplication, policy mapping, safe imported
  defaults, review shape, the review CLI contract and receipt privacy
  (26 tests total).

### Changed

- README reframed around the receipt layer: scanners are optional sensors, the
  gate is the authority, the receipt is the product.
- `docs/WORKFLOW.md` documents `review`, `attest`, `receipt` and the coworker
  workflow, and states honestly that no scanner is bundled.

## 0.1.0-rc1 — 28 Nov 2026

First published slice. The sanitized tree is on
`KI-M4N-Security/gatekeeper` `main`, tagged `v0.1.0-rc1`, after the history
scrub and release review in `docs/PUBLISH.md`.

### Added

- `summary` command: aggregate-only public view of a private evidence log,
  with JSON and Markdown output (`contracts/summary.schema.json`).
- `--version`, `LICENSE`, `SECURITY.md`, `CHANGELOG.md`.
- `scripts/container-check.ps1` and `docs/CONTAINER-TEST.md`: pinned-image,
  offline, read-only container reproduction of the full ladder.
- Evidence redaction for URL credentials/query values, common key-shaped
  tokens and absolute paths; restrictive best-effort log permissions.
- Verification now detects added, missing, changed, unsafe and tree-drift
  entries instead of only comparing previously locked paths.
- Regression tests for drift, traversal rejection, redaction, empty-log
  failure, CLI lock selection and aggregate privacy (21 tests total).

### Fixed

- `fail` counts now reflect enforced findings instead of always reading zero.
- `verify` no longer crashes on a deleted locked file.
- `quarantine --name` rejects traversal and absolute paths, and `--lock` is
  now accepted as documented.
- `init-hook --restore` restores a backed-up hook instead of silently deleting it.
- `prove` honours reviewed URL exceptions and labels read-only state honestly.
- Interpretation rules no longer apply metadata checks to non-skill Markdown.
- `_skill_context` can no longer walk past the filesystem root.

### Changed

- Locking and quarantine copying skip the same excluded paths that `check`
  skips, so caches and fixtures cannot be silently sealed into a lock.
- `log verify` fails on a missing or empty log instead of passing vacuously.
