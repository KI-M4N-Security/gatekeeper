---
name: Bug report
about: Something in the gate is wrong, unsafe or surprising
title: "[bug] "
labels: bug
---

## What happened

<!-- The command, the result, and what you expected instead. -->

## Minimal reproduction

Synthetic input only. Do not paste real skill contents, secrets, tokens, raw
logs, absolute paths or client names.

```text
python gate.py <command> <path>
```

## Environment

- OS:
- Python version (`python --version`):
- Skillgate version (`python gate.py --version`):

## Safety check

- [ ] I removed secrets, real skill contents, raw logs and absolute paths.
- [ ] This is not a request to make enforcement the default.
- [ ] I understand `prove` is a dry run, not a sandbox.
