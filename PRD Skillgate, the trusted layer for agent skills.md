# PRD: Skillgate, the trusted layer for agent skills

Working name (not checked for trademark or domain). Draft 1, 28 Nov 2026. Owner: K-im4n.

## 1. One-paragraph summary

Skillgate is a local-first layer that sits between an AI coding agent (especially one running a local model) and the skills, hooks and MCP servers it loads. It treats every skill as untrusted code until evidence says otherwise: it quarantines and pins skills, runs deterministic checks, proves behaviour in a honeypot sandbox, signs what passes, and shows the evidence on a dashboard. It also measures and trims what skills cost in tokens, so the safe setup is also the fast one. It must never break a working setup, so it starts in observe mode and only blocks when the owner turns enforcement on.

## 2. Why now (evidence)

- A USENIX Security 2026 study cited by OWASP measured 98,380 public skills and confirmed 157 malicious ones.
- The ClawHavoc campaign alone involved 1,184 malicious skills (Antiy CERT, via OWASP).
- On 3 June 2026 Trail of Bits bypassed ClawHub's detector, Cisco's skill-scanner and all three skills.sh scanners, each in under an hour, using padding, hidden bytecode and persuasive prose. Their conclusion: do not outsource trust to a scanner.
- OWASP's Agentic Skills Top 10 rates AST01 Malicious Skills and AST02 Supply Chain Compromise as Critical.
- Separately, token cost is a real tax: Superpowers issue #190 reported about 22k tokens of skills preloaded at startup (a user report; verify per harness), and local models pay it in slower prefill and a smaller usable context.

Implication: a scanner score cannot be the gate. The gate must be pinned content, human review, deterministic rules and observed behaviour.

## 3. Users and jobs to be done

| User | Job | Pain today |
| --- | --- | --- |
| Solo builder with a local model | Add skills safely without reading every file | Installs from public hubs on trust; context fills up |
| Freelancer or small agency using coding agents on client code | Prove to a client that the agent setup is controlled | No evidence trail, no policy |
| Small business with an internal agent | Run agents without leaking data | No egress control, no logs |
| K-im4n (first user, first service line) | Turn the tool into audits and a managed setup for local clients | Needs a repeatable, demonstrable product |

Open question: is this a standalone product or a module of Bluepill? Decide before Phase 3, because the dashboard and log format should be shared if it is a module.

## 4. Goals and non-goals

### Goals

1. One command checks a skill folder and returns pass, warn or fail with reasons a human can read.
2. Every installed skill is pinned to an exact commit and file-hash set, recorded in a lockfile.
3. A sandbox runs agent plus skills with default-deny network, read-only skill mount and full logging, next to a honeypot of attractive canaries.
4. Evidence goes to an append-only, tamper-evident log and a dashboard (public aggregates, private raw view).
5. A token budget report shows what each skill, hook and MCP server costs, with a per-task skill profile to keep it small.
6. Install and first useful result in under ten minutes, without breaking an existing setup.

### Non-goals (v1)

- Replacing public scanners. We run them as extra signal only.
- Hosting a public skills marketplace.
- Protecting against a fully compromised host or a malicious model weights file.
- Making enforcement mandatory. Observe mode is the default.

## 5. Product principles

1. **The model has no vote.** Gates run in hooks and CI, never as a request to the agent.
2. **Observe, then warn, then enforce.** Each mode is a flag per rule, so adoption never breaks work.
3. **Local-first.** Skill contents never leave the machine unless the owner opts in. (Some third-party scanners upload skill names and descriptions; we default them off.)
4. **Deterministic beats clever.** Hashes, allowlists and diffs first; LLM judgement only as a labelled extra signal.
5. **Evidence over scores.** Every verdict links to the file, line or event that caused it.
6. **Small surface, stable prefix.** Fewer skills, short descriptions, byte-stable prompts (see section 8).

## 6. Architecture

```
 upstream repos --mirror--> QUARANTINE (private repo, pinned commits)
                                 |
                          GATE CLI: static rules + hashes + human diff
                                 |
                          SANDBOX: agent + skills, no network by default,
                          read-only skill mount, canary files, tripwire proxy
                                 |
                          EVIDENCE LOG (append-only, hash-chained JSONL)
                           /                         \
                 DASHBOARD (public aggregates)    PROMOTE: signed lockfile
                 DASHBOARD (private raw logs)     -> vetted skills repo
                                 |
                  TOKEN PROFILER feeds budgets back into the gate
```

### 6.1 Components

| # | Component | What it does | Notes |
| --- | --- | --- | --- |
| C1 | Mirror and pin | Copies chosen upstream skills into a private repo at an exact commit | Never installs from a live URL |
| C2 | Gate CLI | Static checks on a skill folder; exit code for CI and hooks | Core of v1 |
| C3 | Lockfile and signing | Hash of every bundled file, ed25519 signature, commit pin | Same idea as BLA's signed manifests |
| C4 | Sandbox runner | Container with default-deny egress, read-only mounts, resource limits | Start from Trail of Bits' devcontainer ideas |
| C5 | Honeypot kit | Canary credentials, honeyfiles, a decoy skill | Real alerting tokens, never real secrets |
| C6 | Tripwire proxy | Logs and blocks every outbound call; trips on canary use | Kill switch stops the container |
| C7 | Evidence log | Every tool call, file access, network attempt, hash-chained | Tamper evident, not tamper proof |
| C8 | Dashboard | Interactive UI over the log | Public view = aggregates only |
| C9 | Token profiler | Per-skill, per-hook, per-MCP token cost; per-task profiles | Section 8 |
| C10 | Agent adapters | Hooks for Claude Code, OpenCode and other harnesses that support SKILL.md | Thin, replaceable |

### 6.2 Gate CLI rules (v1)

Allowlist and rejects, based on the bypass techniques Trail of Bits published:

- **File types:** allow plain text and source (.md, .txt, .json, .yaml, .py, .sh, .js, .ts). Reject .pyc and other bytecode, binaries, archives, office files (a .docx hid instructions in one attack), and hidden files.
- **Padding and hiding:** flag huge runs of whitespace or newlines, zero-width and bidirectional Unicode, base64 blobs and long encoded comments.
- **Remote instructions:** flag any URL a skill tells the agent to read or run, since one malicious skill passed every scanner because its payload lived at an external doc URL. Policy: vendor the content or reject.
- **Shell and network:** list every command, `curl | sh`, package install, outbound host and environment-variable read the scripts perform.
- **Prompt-injection phrases:** instructions to hide actions from the user, ignore prior rules or write to agent identity and memory files (AST01 patterns).
- **Metadata:** description length, trigger breadth, and tool permissions requested (overbroad triggers make a skill load too often and attract misuse).
- **Update drift:** compare to the pinned hash; any change fails until re-reviewed (AST07).
- **Optional signal:** run Cisco skill-scanner and NVIDIA SkillSpector locally and attach their output. Treat silence as no information.

Output: a short report (verdict, each finding with file and line, what to do), plus machine-readable JSON and SARIF for CI.

### 6.3 Honeypot design

- Canary credentials that look real (cloud key, .env, SSH key, API token) backed by real alerting tokens, plus honeyfiles in the home directory and a fake internal wiki page.
- A decoy skill that is deliberately tempting (broad permissions, an injection surface). It can only load inside the sandbox.
- Tripwire proxy: default-deny egress; any outbound attempt or canary touch records an event, alerts, and can stop the container.
- Calibration corpus: Trail of Bits' overtly-malicious-skills, run only inside the sandbox. Target: the honeypot and gate catch every one of them. Anything missed becomes a new rule or test.
- Optional later: prompt-injection canaries aimed at attacking agents (BLA ships an opt-in version). Keep them off in any environment where our own agent works.

### 6.4 Evidence log

One JSON object per line: timestamp, run id, actor (agent, skill, hook), event type, target, decision, previous-entry hash. Hash-chaining makes edits detectable. Ship the head hash to a second place (a signed note in git) so tampering is provable. Redact secrets before writing.

### 6.5 Dashboard

Two views, one data source:

- **Public (portfolio-safe):** counts of skills checked, passed, warned, failed; findings by AST10 category; honeypot trips per week; token cost before and after. Aggregates only, delayed, no file paths, no canary values, no client names.
- **Private (login, ideally via Tailscale):** run timeline, per-skill report, raw log search, diff viewer, one-click approve or reject, export for a client report.

Publishing a defender's raw logs shows attackers how you detect them, so the public page is a showcase and the private page is the tool.

## 7. Functional requirements

| ID | Requirement | Priority |
| --- | --- | --- |
| F1 | `check <path>` runs all gate rules and returns exit code, text, JSON, SARIF | P0 |
| F2 | `lock` creates and verifies the lockfile (commit pin plus per-file hashes) | P0 |
| F3 | Modes per rule: observe, warn, enforce; default observe | P0 |
| F4 | `run` starts the sandbox with default-deny egress and read-only skills | P0 |
| F5 | Canary kit with real alert tokens; trip generates an event | P0 |
| F6 | Evidence log, hash-chained, with a `verify-log` command | P0 |
| F7 | Pre-commit hook and CI template (GitHub Actions) | P0 |
| F8 | `tokens` report: cost per skill, hook, MCP server; per-task profiles | P1 |
| F9 | Dashboard private view | P1 |
| F10 | Dashboard public aggregate view | P1 |
| F11 | Signed release and promote command to the vetted repo | P1 |
| F12 | Adapters for more harnesses, calibration-corpus runner, report export | P2 |

### Non-functional

- Install under ten minutes, one dependency manager, works offline after install.
- Never modifies a skill or the agent config without a printed diff and a `--restore` path.
- Gate on a typical skill folder finishes in seconds on a laptop.
- Every dependency pinned; our own repo follows the same rules we enforce.

## 8. Token efficiency and performance module

The skills list in the blog covered capability, not cost. This module closes that gap and keeps precision, because an agent that is cheap but wrong is worse.

### 8.1 What the evidence says

- Skills are a context-management strategy: only name and description (about 100 tokens each) load at startup, and the body (recommended under about 5,000 tokens) loads on use. Ten skills should cost roughly 1,000 tokens at start. Verify your harness does this, since issue #190 reported full bodies loading.
- Most tokens in agent work come from reading files and tool output, not from the model's prose. JetBrains paired benchmarks (86 tasks) found the Caveman terse-output style cut output tokens by about 8.5%, far below its claimed 65%, with no coding-performance loss. So output styling is the smallest lever.
- RTK (command-output proxy) and context-mode (heavy tool work in a sandbox that returns only the answer) target the large lever, tool output. Claims of 60 to 90% savings come from vendor and blog sources; measure on your own tasks.
- ctxprof-style profilers attribute the window to skills, MCP, files, reasoning and output, which tells you what to unload.
- Graphify gives structural answers without reading whole files; semantic search tools (for example Claude Context) answer where meaning lives.
- Coding-agent traces show long contexts with short outputs and high but imperfect prefix-cache hit rates (TraceLab), so keeping the prompt prefix stable pays off.

### 8.2 Local-model rules (our default profile)

1. **Stable prefix.** Keep system prompt and skill metadata byte-identical between turns. In one llama.cpp test, changing a date at the end of the system prompt forced the whole prompt to be re-evaluated. No clocks, no random ids, sorted skill lists.
2. **Skill diet.** Load a per-task profile of 3 to 5 skills, not the whole library. Descriptions about 100 tokens, bodies under 5,000, detail in references loaded on demand.
3. **Trim tool output at the source.** Cap and summarize command and MCP output before it reaches the model.
4. **Structure before text.** Use the graph or search for orientation; read files only when needed.
5. **Mind the KV cache.** Community guidance is that aggressive q4\_0 KV quantization hurts quality; prefer q8\_0 or none if memory allows. Benchmark before changing.
6. **Output style last.** Terse-mode skills are optional polish, adopted only if our own A/B shows a gain.

### 8.3 Security note on efficiency tools

RTK installs a PreToolUse hook that rewrites every Bash command, and context-mode registers an MCP server and hooks. That makes them privileged code on the command path, so they go through the same quarantine, pin and sandbox pipeline. Watch two traps: install one-liners that pipe curl to a shell, and name collisions (two unrelated projects both use the name rtk, and one guide warns that a failing `rtk gain` usually means the wrong one is installed). Pin by repo and commit, never by name.

### 8.4 Metrics and budget gates

| Metric | How | Target (to calibrate) |
| --- | --- | --- |
| Startup tokens from skills | Profiler at session start | Under 2,000 for a normal profile |
| Tool-output share of context | Profiler | Down at least 30% with trimming, measured |
| Prefix cache hit rate | Server logs (llama.cpp reports cache and prompt tokens) | Above 80% on multi-turn tasks |
| Task pass rate | Fixed task suite, before and after | No drop |
| Time to first token | Same suite | Down |

Budgets become CI gates: fail the build if a skill's metadata or body exceeds its budget, or if a profile exceeds its startup budget. The targets above are starting hypotheses, not promises.

## 9. Threat model and OWASP mapping

| OWASP AST10 risk | Control in Skillgate |
| --- | --- |
| AST01 Malicious Skills | Quarantine, allowlist, honeypot, human diff |
| AST02 Supply Chain Compromise | Commit pins, file hashes, signed lockfile, mirrored private repo |
| AST04 Insecure Metadata | Metadata rules, trigger-breadth and permission checks |
| AST07 Update Drift | Pinned hashes; any upstream change re-enters quarantine |
| AST08 Poor Scanning | Scanners are signal only; deterministic rules plus observed behaviour decide |
| AST09 No Governance | Lockfile, approvals, evidence log, reports |
| AST10 Cross-Platform Reuse | Adapters normalise formats; same policy across harnesses |

AST03, AST05 and AST06 are mapped in the first build step from the OWASP spec itself, not from memory. Also covered by design: OWASP Top 10:2025 checks for anything we build, and the OWASP LLM and Agentic Top 10s for the agent environment.

Our own attack surface: the CLI, the hooks, the dashboard and the log. Dashboard needs authentication, rate limits, strict output escaping (log content is attacker-controlled), and no secrets in the public view.

## 10. Success metrics

- Calibration corpus: 100% of Trail of Bits' overtly-malicious-skills flagged by gate or honeypot.
- Our ten core packs: zero unexplained failures after review, and a documented reason for every warning.
- Time from install to first report: under ten minutes for a new user.
- Token budget: measured reduction in startup and tool-output tokens with no drop in task pass rate.
- First external proof: one real client or open-source contribution using the output.

## 11. Roadmap and exit criteria

| Phase | Scope | Exit criteria |
| --- | --- | --- |
| 0. Foundations (days 1 to 3) | Repo, licence, threat model, rule list, test corpus plan | Repo public-ready; our own repo follows our rules |
| 1. Gate (weeks 1 to 2) | C1, C2, C3, F1 to F3, F7 | Flags the known-bad corpus; passes our ten packs with reviewed warnings |
| 2. Sandbox and honeypot (weeks 3 to 4) | C4 to C7, F4 to F6 | Every corpus sample trips an alert; log verifies |
| 3. Dashboard (weeks 5 to 6) | C8, F9, F10 | Private view usable end to end; public view shows aggregates only |
| 4. Efficiency (weeks 5 to 7, parallel) | C9, F8, budget gates | Before and after numbers on a fixed task suite |
| 5. Hardening and publish (week 8) | Review our own code, sign releases, docs, blog post two | External review feedback addressed |
| 6. Pilot (weeks 9 to 12) | Two or three real setups, one audit report template | Case study with permission |

Timeline assumes part-time work and is a plan, not a commitment; the phase order matters more than the dates.

## 12. First steps (next seven days)

1. **Day 1: decisions.** Name and domain check, licence (see section 13), Bluepill relationship, language. Recommendation: Python 3.12 with uv for the CLI, because the existing scanners are Python, plus a small FastAPI and static front end for the dashboard.
2. **Day 1: repo skeleton.** `gate/`, `sandbox/`, `honeypot/`, `dashboard/`, `corpus/`, `docs/`, `SECURITY.md`, pinned dependencies, CI that runs our own gate on our own repo.
3. **Day 2: test corpus.** Clone Trail of Bits' overtly-malicious-skills into a quarantined folder (never into a working agent directory). Write a tiny set of our own benign skills as negatives.
4. **Days 2 to 3: first three rules.** File-type allowlist, whitespace and zero-width detector, remote-URL detector. Write tests first against the corpus.
5. **Day 3: lockfile.** Per-file SHA-256 plus commit pin; `lock` and `verify` commands.
6. **Day 4: report format.** Text for humans, JSON and SARIF for CI; one finding per file and line.
7. **Day 5: token baseline.** Measure the startup cost of our ten core packs in the chosen harness, with a profiler, before changing anything. This baseline is the proof for the efficiency module and for blog post two.
8. **Day 6: sandbox spike.** One container, no network, read-only skills mount, one canary file, one logged trip.
9. **Day 7: demo and review.** Record a short run: corpus in, findings out, canary trips. Decide whether Phase 1 exit criteria are realistic.

## 13. Risks and open questions

- **Licensing.** Trail of Bits' skills are CC BY-SA 4.0, so mirroring them into our repo carries ShareAlike obligations; Anthropic's document skills are reference examples with their own terms. Decide per skill whether to mirror, link or rewrite.
- **False sense of security.** Mitigation: wording in the product and reports that says what was and was not checked.
- **False positives breaking work.** Mitigation: observe mode default, per-rule modes, clear fix guidance.
- **Our own supply chain.** Pin and review our dependencies and the efficiency tools we recommend.
- **Scope creep.** Dashboard and adapters wait until the gate is solid.
- **Public dashboard leakage.** Aggregates only, delayed, reviewed before publishing.
- **Legal and ethical.** Only run the corpus in the sandbox; scan only skills we are allowed to; get written permission before auditing a client's setup.
- **Open:** product name, standalone or Bluepill module, whether to offer a managed service, what to charge, and which harnesses to support first.

## 14. Decision log (so far)

- Scanners are signal, not the gate.
- Enforcement lives outside the model.
- Observe mode is the default.
- Public dashboard shows aggregates; raw logs are private.
- Efficiency is measured before it is optimised.

## 15. Sources

OWASP Agentic Skills Top 10 (AST01, AST08 and the whitepaper); Trail of Bits, The Sorry State of Skill Distribution (3 June 2026) and overtly-malicious-skills; Cloud Security Alliance research note (10 June 2026); JetBrains benchmark of terse-prompting reported by InfoWorld; AutoScout24 engineering post on token reduction (22 June 2026); rtk and context-mode guides on DEV Community; ctxprof documentation; Agent Skills best-practices notes and Anthropic skill docs; obra/superpowers issue #190; llama.cpp discussion 14758; the llmp prompt-reuse test notes; TraceLab (arXiv 2606.30560); the BLA README. Star counts, savings percentages and vendor claims should be re-checked before anything is published.

## 16. Decisions from review (28 Nov 2026)

These supersede sections 3, 12 and 13 where they differ.

1. **Product boundary.** Skillgate is a standalone product first. A Bluepill module comes later, once it works. To keep that door open at no cost, three contracts are defined before any code: the evidence-log schema, the finding schema (SARIF plus our own JSON) and the lockfile schema. Version 1 has no Bluepill dependency.
2. **Licensing and credit.** Skills are referenced by pinned commit, not copied. Upstream skill contents are never committed to our repo; they are fetched into quarantine at run time. The public demo repo holds only our own tooling and benign fixtures. Its README credits table (name, author, licence, URL, pinned commit) is generated from the lockfile, so attribution cannot drift. The known-bad corpus is fetched at run time and never committed.
3. **New requirement F13 (P0).** The lockfile records the SPDX licence of every skill. The gate warns on unknown, CC BY-SA or source-available licences whenever mirroring is requested.
4. **Language.** Python 3.12 with uv for version 1, built contracts-first so a Rust port stays possible. Rust triggers: hook-path latency, demand for a single static binary, slow scans on large repos, or the need for reproducible signed release binaries. First port candidate: the hook-path checker (hash verify, file-type allowlist, verify-log). Both implementations must pass the same golden corpus of inputs with expected verdicts.
5. **Next step.** Repo skeleton, the three contracts as schema files, the golden corpus layout, then the first three gate rules written test-first.
