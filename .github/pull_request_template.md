# Pull request

## What changed

<!-- One paragraph. Link the issue if there is one. -->

## Why

<!-- The decision or bug this fixes. -->

## Checks

- [ ] `python gate.py selftest` is green.
- [ ] `python gate.py check .` is PASS with 0 fail and 0 warn.
- [ ] New rules have a synthetic fixture and a golden expected verdict.
- [ ] The default mode is unchanged or explicitly justified.
- [ ] Docs and the fix text describe what the code actually does.

## Privacy

- [ ] No real skill contents, client work or personal prompts.
- [ ] No secrets, tokens, keys or live credentials.
- [ ] No raw logs, lock files, quarantine copies or backups.
- [ ] No absolute paths, usernames, hostnames or internal URLs.

## Compatibility

- [ ] Standard library only, Python 3.10.
- [ ] No network access in tests.
- [ ] No breaking change to the finding, lockfile, evidence or summary schema.
- [ ] Observe-by-default and the restore path are intact.
