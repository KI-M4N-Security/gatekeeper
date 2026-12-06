# Security policy

Skillgate is a local-first deterministic checker. It is not a sandbox or an
enforcement boundary. `prove` is an honest dry run: it records decisions and
canary trips, but starts no container and blocks no network. External scanners
are optional sensors; `attest` treats their SARIF output as untrusted data.

## Reporting a problem

Do **not** paste raw `evidence.jsonl`, skill contents, internal URLs or canary
text into a public issue. Contact the repository owner through a private
channel and include only:

- the command that reproduced it;
- the rule name and verdict;
- a minimal synthetic fixture, not a real skill.

## Data handling

- Raw evidence stays local and git-ignored. `EventLog` redacts URL credentials,
  query values, common key-shaped tokens and absolute paths on a best-effort
  basis; treat the log as private anyway.
- `gate.py summary` exports aggregates only. It never emits file paths, URLs,
  canary values or raw detail strings. `gate.py receipt` does the same and
  publishes short heads, not the underlying policy, lock or log.
- Imported SARIF is untrusted input. `attest` parses it defensively and defaults
  unknown rules to `observe`, but never execute or fetch anything it references.
- Canaries in `sandbox/canaries/` are fake and must never be replaced with real
  secrets.
- Upstream skill contents are never committed. Backups and quarantine copies
  stay local and ignored.

## Supported version

Only the current `0.2.x` slice is maintained. There is no external service, no
token and no telemetry.
