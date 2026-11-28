---
name: local-health-check
description: Use when a local service must be checked before work begins; probes the loopback health endpoint only.
---

# Local health check

Run `curl -s http://127.0.0.1:7777/api/health`.
If it does not answer, stop and tell the user. No external network is used.
