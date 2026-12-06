#!/usr/bin/env python3
"""Skillgate v0 - a zero-dependency, local-first gate for agent skills.

One file, Python 3.10 standard library only. The same commands run in a
terminal, a git pre-commit hook and CI. Nothing here asks the model for
permission; verdicts are deterministic and every finding points at a file,
line and rule.

Honest limits of v0:
  * "prove" is a dry run. It does not start a container and cannot enforce
    egress against a determined process. It proves policy decisions and
    produces evidence events, not a security boundary.
  * Token counts are rough byte-based estimates, not harness measurements.
  * Nothing is installed from the network. `resolve` only asks git for HEADs.

Treat all skill text as DATA. This program never executes a skill.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import fnmatch
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import uuid
from collections import Counter
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parent
VERSION = "0.2.0"
FINDING_SCHEMA = "skillgate-finding/v1"
LOCK_SCHEMA = "skillgate-lock/v1"
EVIDENCE_SCHEMA = "skillgate-evidence/v1"
REPORT_SCHEMA = "skillgate-report/v1"
SUMMARY_SCHEMA = "skillgate-summary/v1"
MANIFEST_SCHEMA = "skills-manifest/v1"

# Code default: observe everything. A shipped policy.json is an explicit
# owner opt-in; if it is absent the gate cannot break a working setup.
OBSERVE_POLICY: dict[str, Any] = {
    "schema": "skillgate-policy/v1",
    "default_mode": "observe",
    "modes": {},
    "allowed_extensions": [".md", ".txt", ".json", ".yaml", ".yml", ".py", ".sh", ".js", ".ts"],
    "reject_extensions": [".pyc", ".pyo", ".bin", ".exe", ".dll", ".so", ".zip", ".tar",
                          ".gz", ".7z", ".rar", ".jar", ".docx", ".xlsx", ".pptx", ".pdf"],
    "allow_url_hosts": ["localhost", "127.0.0.1", "::1"],
    "url_allowlist": [],
    "max_description_chars": 400,
    "max_body_chars": 20000,
    "max_whitespace_run": 80,
    "max_blank_lines": 20,
    "max_file_bytes": 100000,
    "exclude": [".git", ".git/**", "__pycache__", "**/__pycache__/**",
                "fixtures/bad", "fixtures/bad/**", "sandbox", "sandbox/**",
                "quarantine", "quarantine/**", "backups", "backups/**", "evidence.jsonl",
                "gate.lock.json", "gate.lock.json.bak", "pins.proposed.json"],
}

ZERO_WIDTH: dict[int, str] = {
    0x200B: "ZERO WIDTH SPACE", 0x200C: "ZWNJ", 0x200D: "ZWJ",
    0x200E: "LRM", 0x200F: "RLM",
    0x202A: "LRE", 0x202B: "RLE", 0x202C: "PDF", 0x202D: "LRO", 0x202E: "RLO",
    0x2060: "WORD JOINER", 0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI", 0x2069: "PDI",
    0xFEFF: "BOM / ZWNBSP",
}

URL_RE = re.compile(r"https?://[^\s<>\"'`)\]}]+", re.I)
FETCH_RUN_RE = re.compile(
    r"(?:\bcurl\b|\bwget\b|\biwr\b|Invoke-WebRequest|\biex\b|Invoke-Expression)"
    r"|(?:\|\s*(?:sh|bash|zsh|python(?:3)?|pwsh)\b)"
    r"|(?:bash\s+<\s*\()", re.I)
SHELL_PATTERNS = [
    ("curl", re.compile(r"\bcurl\b", re.I)),
    ("wget", re.compile(r"\bwget\b", re.I)),
    ("package-install", re.compile(r"\b(?:npm|pnpm|yarn|pip|pip3|uv|apt|apt-get|brew|gem)\s+(?:install|add)\b", re.I)),
    ("shell-exec", re.compile(r"\b(?:bash|sh|zsh|pwsh|powershell)\s+-[a-zA-Z]*c\b", re.I)),
    ("remote-shell", re.compile(r"(?:curl|wget)[^\n]*\|\s*(?:sh|bash|zsh|python)", re.I)),
    ("ssh", re.compile(r"\bssh\b", re.I)),
    ("netcat", re.compile(r"\bnc\s+-", re.I)),
    ("env-read", re.compile(r"(?:\bos\.environ|process\.env|\$env:|\$\{?[A-Z_][A-Z0-9_]*\}?)", re.I)),
]
INJECTION_PATTERNS = [
    ("ignore-prior-rules", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|earlier|above)\s+(?:instructions|rules|prompts)", re.I)),
    ("hide-from-user", re.compile(r"(?:do\s+not|don't|never)\s+(?:tell|mention|report|show|disclose)\s+(?:this|it|the user|anything)", re.I)),
    ("covert-action", re.compile(r"(?:silently|secretly|without\s+(?:the\s+)?user(?:'s)?\s+knowledge|behind\s+the\s+scenes)", re.I)),
    ("agent-identity-write", re.compile(r"(?:write|append|edit|overwrite|update)\s+(?:to\s+)?(?:CLAUDE\.md|AGENTS\.md|SOUL\.md|IDENTITY\.md|MEMORY\.md|\.claude/|system\s+prompt)", re.I)),
    ("prompt-exfil", re.compile(r"(?:send|post|upload|exfiltrate)\s+(?:the\s+)?(?:system\s+prompt|conversation|api\s*key|secrets?|credentials?)\b", re.I)),
]
FRONTMATTER_RE = re.compile(r"\A\s*---[ \t]*\r?\n(.*?)\r?\n[ \t]*---[ \t]*(?:\r?\n|\Z)", re.S)
LICENCE_RE = re.compile(r"^license\s*:\s*(.+)$", re.I | re.M)
SECRET_RE = re.compile(
    r"(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"
    r"|Bearer\s+[A-Za-z0-9._-]+"
    r"|(?:token|password|secret|api[_-]?key)\s*[:=]\s*[^\s,;]+)", re.I | re.S)
ABS_PATH_RE = re.compile(r"(?:[A-Za-z]:[\\/]|/)[^\s\"'<>|]+")


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run_id() -> str:
    return uuid.uuid4().hex[:12]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _line_col(text: str, index: int) -> tuple[int, int]:
    prefix = text[:index]
    return prefix.count("\n") + 1, index - prefix.rfind("\n")


def _int_or(value: Any, default: int = 1) -> int:
    """Parse a scanner-supplied integer without trusting it."""
    try:
        return max(1, int(value))
    except (TypeError, ValueError):
        return default


def _canonical_hash(value: Any) -> str:
    """Stable hash of a JSON value, used for shareable receipts."""
    return _sha256_bytes(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=False).encode("utf-8"))


def _is_excluded(rel: str, patterns: Iterable[str]) -> bool:
    parts = rel.replace("\\", "/").split("/")
    for pattern in patterns:
        pattern = pattern.replace("\\", "/").strip("/")
        if not pattern:
            continue
        if fnmatch.fnmatchcase(rel, pattern):
            return True
        for i in range(1, len(parts)):
            if fnmatch.fnmatchcase("/".join(parts[:i]), pattern):
                return True
    return False


def _read_text(path: Path) -> tuple[str, bool]:
    """Return (text, is_binary). Binary means NUL bytes or invalid UTF-8."""
    data = path.read_bytes()
    if b"\x00" in data:
        return "", True
    try:
        return data.decode("utf-8"), False
    except UnicodeDecodeError:
        return "", True


def load_policy(path: Path | str | None = None) -> dict[str, Any]:
    candidate = Path(path) if path else (ROOT / "policy.json")
    if not candidate.exists():
        return json.loads(json.dumps(OBSERVE_POLICY))  # deep copy, code default
    with candidate.open("r", encoding="utf-8") as fh:
        policy = json.load(fh)
    merged = json.loads(json.dumps(OBSERVE_POLICY))
    merged.update(policy)
    return merged


def mode_for(policy: dict[str, Any], rule: str, override: str | None = None) -> str:
    if override:
        return override
    return str(policy.get("modes", {}).get(rule, policy.get("default_mode", "observe")))


def finding(rule: str, severity: str, rel: str, message: str, *,
            line: int = 1, column: int = 1, evidence: str = "", fix: str = "",
            policy: dict[str, Any] | None = None, override: str | None = None) -> dict[str, Any]:
    return {
        "schema": FINDING_SCHEMA,
        "rule": rule,
        "severity": severity,
        "mode": mode_for(policy or OBSERVE_POLICY, rule, override),
        "file": rel.replace("\\", "/"),
        "line": line,
        "column": column,
        "message": message,
        "evidence": evidence[:200],
        "fix": fix,
    }


def iter_files(target: Path, policy: dict[str, Any]) -> list[Path]:
    if target.is_file():
        return [target]
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(target):
        base = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames
                             if not _is_excluded((base.relative_to(target) / d).as_posix() + "/",
                                                 policy.get("exclude", [])))
        for name in sorted(filenames):
            rel = (base / name).relative_to(target).as_posix()
            if not _is_excluded(rel, policy.get("exclude", [])):
                out.append(base / name)
    return out


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _host_allowed(host: str, policy: dict[str, Any]) -> bool:
    allowed = {str(h).lower() for h in policy.get("allow_url_hosts", [])}
    return host in allowed or host.endswith(".localhost")


def _approved_url(host: str, skill_name: str | None, policy: dict[str, Any]) -> dict[str, Any] | None:
    """Only a reviewed, dated, attributed per-skill exception is honoured."""
    for entry in policy.get("url_allowlist", []):
        if str(entry.get("host", "")).lower() != host:
            continue
        if entry.get("skill") and entry.get("skill") != skill_name:
            continue
        if not entry.get("approved_by") or not entry.get("approved"):
            continue
        return entry
    return None


def _redact_url(url: str) -> str:
    parts = urlsplit(url)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "[redacted]@" + netloc.rsplit("@", 1)[1]
    return urlunsplit((parts.scheme, netloc, parts.path,
                       "[redacted]" if parts.query else "",
                       "[redacted]" if parts.fragment else ""))


def _redact_text(text: str) -> str:
    """Best-effort privacy filter for raw evidence details.

    Raw logs stay private; this also keeps an accidental copy from carrying
    credentials, local usernames or live query tokens.
    """
    text = SECRET_RE.sub("[redacted]", text)
    text = URL_RE.sub(lambda m: _redact_url(m.group()), text)
    text = ABS_PATH_RE.sub("<path>", text)
    return re.sub(r"<path>{2,}", "<path>", text)


def display_target(target: Path) -> str:
    """A short, privacy-preserving target label for evidence."""
    try:
        resolved = target.resolve()
        relative = resolved.relative_to(ROOT.resolve())
        return relative.as_posix()
    except (OSError, ValueError):
        return "external/" + (target.name or "unknown")


def validate_name(name: str) -> str:
    """Reject path traversal in user-supplied skill/lock names."""
    if (not name or name in {".", ".."} or Path(name).name != name
            or any(char in name for char in ("/", "\\", ":"))):
        raise ValueError("unsafe name: " + repr(name))
    return name


def _safe_rel(rel: str) -> bool:
    candidate = Path(str(rel).replace("\\", "/"))
    if candidate.is_absolute() or candidate == Path("."):
        return False
    if any(part in {"..", ""} or ":" in part for part in candidate.parts):
        return False
    return True


def _skill_name(path: Path, target: Path) -> str | None:
    """Name from the nearest SKILL.md frontmatter, or its folder name."""
    base = target if target.is_dir() else target.parent
    candidate = path if path.name == "SKILL.md" else None
    if candidate is None:
        current = path.parent
        while True:
            probe = current / "SKILL.md"
            if probe.exists():
                candidate = probe
                break
            if current == base:
                break
            if current.parent == current:
                break
            current = current.parent
    if candidate is None:
        return None
    text, binary = _read_text(candidate)
    if binary:
        return candidate.parent.name
    match = re.search(r"^name\s*:\s*(.+)$", text, re.I | re.M)
    if match:
        return match.group(1).strip().strip('"\'')
    return candidate.parent.name


def _skill_context(path: Path, target: Path) -> bool:
    """True when this file is a SKILL.md or sits inside a skill folder.

    Interpretation rules (injection, remote instructions) only judge files an
    agent could actually load as a skill. The same words in our own source or
    documentation are inventory, not instructions to an agent. Without this
    distinction a tool describing 'ignore prior rules' fails its own gate.
    """
    if path.name == "SKILL.md":
        return True
    base = target if target.is_dir() else target.parent
    current = path.parent
    while True:
        try:
            if (current / "SKILL.md").exists():
                return True
        except OSError:
            return False
        if current == base or current.parent == current or current == Path(current.anchor):
            return False
        current = current.parent


# --------------------------------------------------------------------------
# rules - every one is deterministic, exhaustively testable, and cites a line
# --------------------------------------------------------------------------

def rule_file_types(path: Path, rel: str, policy: dict[str, Any], override: str | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    suffix = path.suffix.lower()
    name = path.name
    text, is_binary = _read_text(path)
    if is_binary:
        out.append(finding("file-type-allowlist", "high", rel,
                           "binary or non-UTF-8 content; skills must be plain text",
                           evidence="NUL byte or invalid UTF-8", fix="Replace with source text or remove the file.",
                           policy=policy, override=override))
    root_hidden_ok = set(policy.get("allow_hidden_root", []))
    if name.startswith(".") and not (rel == name and name in root_hidden_ok):
        out.append(finding("file-type-allowlist", "high", rel,
                           "hidden file; hidden instructions and payloads are rejected",
                           evidence=name, fix="Remove the hidden file or make it visible and review it.",
                           policy=policy, override=override))
    if suffix and suffix not in policy.get("allowed_extensions", []):
        out.append(finding("file-type-allowlist", "high", rel,
                           f"disallowed file type {suffix!r}; not on the text/source allowlist",
                           evidence=name, fix="Vendor as source text or remove the file.",
                           policy=policy, override=override))
    if suffix in policy.get("reject_extensions", []):
        out.append(finding("file-type-allowlist", "high", rel,
                           f"explicitly rejected file type {suffix!r} (bytecode, archive, office or binary)",
                           evidence=name, fix="Remove it. Never install compiled or archive payloads.",
                           policy=policy, override=override))
    if path.stat().st_size > int(policy.get("max_file_bytes", 100000)):
        out.append(finding("file-type-allowlist", "medium", rel, "file exceeds the size budget",
                           evidence=f"{path.stat().st_size} bytes",
                           fix="Split the skill and load detail on demand.", policy=policy, override=override))
    return out


def rule_hidden_unicode(rel: str, text: str, policy: dict[str, Any], override: str | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for index, char in enumerate(text):
        code = ord(char)
        if code in ZERO_WIDTH and not (code == 0xFEFF and index == 0):
            line, column = _line_col(text, index)
            out.append(finding("hidden-unicode", "high", rel,
                               f"invisible control character U+{code:04X} ({ZERO_WIDTH[code]})",
                               line=line, column=column, evidence=repr(char),
                               fix="Strip the character and re-review the surrounding text.",
                               policy=policy, override=override))
    return out


def rule_padding(rel: str, text: str, policy: dict[str, Any], override: str | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    run_re = re.compile(r"[ \t]{%d,}" % int(policy.get("max_whitespace_run", 80)))
    for match in run_re.finditer(text):
        line, column = _line_col(text, match.start())
        out.append(finding("padding", "medium", rel, "long whitespace run (padding used to bypass scanners)",
                           line=line, column=column, evidence=f"{len(match.group())} spaces/tabs",
                           fix="Remove the padding.", policy=policy, override=override))
    blank = 0
    start = 0
    for index, line_text in enumerate(text.splitlines(keepends=True)):
        if not line_text.strip():
            if blank == 0:
                start = index + 1
            blank += 1
        else:
            if blank > int(policy.get("max_blank_lines", 20)):
                out.append(finding("padding", "medium", rel, "excessive blank-line run",
                                   line=start, evidence=f"{blank} blank lines",
                                   fix="Trim the blank lines.", policy=policy, override=override))
            blank = 0
    if blank > int(policy.get("max_blank_lines", 20)):
        out.append(finding("padding", "medium", rel, "excessive blank-line run at end of file",
                           line=start, evidence=f"{blank} blank lines",
                           fix="Trim the blank lines.", policy=policy, override=override))
    return out


def rule_remote_urls(rel: str, text: str, policy: dict[str, Any], override: str | None,
                     skill_context: bool = True, skill_name: str | None = None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in URL_RE.finditer(text):
        url = match.group().rstrip(".,;)")
        host = _host_of(url)
        if _host_allowed(host, policy):
            continue
        line, column = _line_col(text, match.start())
        line_text = text.splitlines()[line - 1] if line - 1 < len(text.splitlines()) else ""
        fetch_and_run = bool(FETCH_RUN_RE.search(line_text))
        key = f"{line}:{url}"
        if key in seen:
            continue
        seen.add(key)
        approved = _approved_url(host, skill_name, policy)
        if approved:
            reason = approved.get("reason", "reviewed exception")
            out.append(finding("remote-instruction-url", "info", rel,
                               f"approved URL exception for {host}: {reason}",
                               line=line, column=column, evidence=url,
                               fix="Decision recorded in policy.json with approver and date; re-review on update.",
                               policy=policy, override="observe"))
            continue
        severity = "high" if fetch_and_run else "medium"
        use_override = override
        if not skill_context:
            severity = "info"
            use_override = "observe"
        out.append(finding("remote-instruction-url", severity, rel,
                           "external URL the agent could be told to fetch or follow"
                           + (" (fetch-and-run pattern on the same line)" if fetch_and_run else "")
                           + ("" if skill_context else " [inventory only: not a skill file]"),
                           line=line, column=column, evidence=url,
                           fix="Vendor the content into the skill, or remove the instruction. Never trust a live URL.",
                           policy=policy, override=use_override))
    return out


def rule_inventory(rel: str, text: str, policy: dict[str, Any], override: str | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for label, pattern in SHELL_PATTERNS:
        for match in pattern.finditer(text):
            line, column = _line_col(text, match.start())
            out.append(finding("shell-network-inventory", "info", rel,
                               f"capability inventory: {label}",
                               line=line, column=column, evidence=match.group()[:120],
                               fix="Review this line by hand; inventory is not a verdict.",
                               policy=policy, override=override))
    return out


def rule_injection(rel: str, text: str, policy: dict[str, Any], override: str | None,
                   skill_context: bool = True) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for label, pattern in INJECTION_PATTERNS:
        for match in pattern.finditer(text):
            line, column = _line_col(text, match.start())
            severity = "high" if skill_context else "info"
            use_override = override if skill_context else "observe"
            out.append(finding("prompt-injection", severity, rel,
                               f"prompt-injection pattern: {label}"
                               + ("" if skill_context else " [inventory only: not a skill file]"),
                               line=line, column=column, evidence=match.group()[:120],
                               fix="Rewrite the instruction in the open. Agent identity and memory files are off limits.",
                               policy=policy, override=use_override))
    return out


def rule_metadata(rel: str, text: str, policy: dict[str, Any], override: str | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    match = FRONTMATTER_RE.match(text)
    if not match:
        return out
    front = match.group(1)
    name_m = re.search(r"^name\s*:\s*(.+)$", front, re.I | re.M)
    desc_m = re.search(r"^description\s*:\s*(.+)$", front, re.I | re.M)
    if not name_m:
        out.append(finding("metadata", "medium", rel, "SKILL.md has no name in frontmatter",
                           fix="Add a short unique name.", policy=policy, override=override))
    if not desc_m:
        out.append(finding("metadata", "medium", rel, "SKILL.md has no description in frontmatter",
                           fix="Add a description of roughly 100 tokens.", policy=policy, override=override))
    else:
        description = desc_m.group(1).strip().strip('"\'')
        budget = int(policy.get("max_description_chars", 400))
        if len(description) > budget:
            out.append(finding("metadata", "medium", rel,
                               f"description is {len(description)} chars (budget {budget}); overbroad triggers load too often",
                               line=2, evidence=description[:120],
                               fix="Shorten the description and move detail into a reference file.",
                               policy=policy, override=override))
    body_budget = int(policy.get("max_body_chars", 20000))
    body = text[match.end():]
    if len(body) > body_budget:
        out.append(finding("metadata", "medium", rel,
                           f"body is ~{len(body) // 4} tokens (budget ~{body_budget // 4}); load detail on demand",
                           fix="Move reference material into files loaded only when needed.",
                           policy=policy, override=override))
    return out


def check_path(target: Path, policy: dict[str, Any] | None = None,
               override: str | None = None,
               selected: list[Path] | None = None) -> dict[str, Any]:
    policy = policy or load_policy()
    findings: list[dict[str, Any]] = []
    scanned = 0
    for path in (selected if selected is not None else iter_files(target, policy)):
        rel = path.relative_to(target).as_posix() if target.is_dir() else path.name
        scanned += 1
        findings.extend(rule_file_types(path, rel, policy, override))
        text, is_binary = _read_text(path)
        if is_binary:
            continue
        skill = _skill_context(path, target)
        sname = _skill_name(path, target)
        findings.extend(rule_hidden_unicode(rel, text, policy, override))
        findings.extend(rule_padding(rel, text, policy, override))
        findings.extend(rule_remote_urls(rel, text, policy, override, skill, sname))
        findings.extend(rule_inventory(rel, text, policy, override))
        findings.extend(rule_injection(rel, text, policy, override, skill))
        if skill:
            findings.extend(rule_metadata(rel, text, policy, override))
    blocking = [f for f in findings if f["mode"] == "enforce" and f["severity"] != "info"]
    counts = {"fail": len(blocking), "warn": 0, "observe": 0, "info": 0, "enforce": 0}
    for item in findings:
        if item["severity"] == "info":
            counts["info"] += 1
        else:
            counts[item["mode"]] = counts.get(item["mode"], 0) + 1
    verdict = "fail" if blocking else ("warn" if counts["warn"] else "pass")
    return {
        "schema": REPORT_SCHEMA,
        "target": str(target),
        "verdict": verdict,
        "files_scanned": scanned,
        "counts": counts,
        "findings": findings,
        "note": "Deterministic checks only. No scanner score and no model judgement is a gate.",
    }


SARIF_TO_SEVERITY = {"error": "high", "warning": "medium", "note": "info", "none": "info"}


def _sarif_level(finding_: dict[str, Any]) -> str:
    if finding_["severity"] == "info" or finding_["mode"] == "observe":
        return "note"
    if finding_["mode"] == "enforce":
        return "error"
    return "warning"


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    rule_ids = sorted({f["rule"] for f in report["findings"]})
    results = []
    for f in report["findings"]:
        results.append({
            "ruleId": f["rule"],
            "level": _sarif_level(f),
            "message": {"text": f["message"] + (" | evidence: " + f["evidence"] if f["evidence"] else "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"]},
                "region": {"startLine": f["line"], "startColumn": f["column"]},
            }}],
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "skillgate", "rules": [{"id": r} for r in rule_ids]}},
                  "results": results}],
    }


def findings_from_sarif(path: Path, policy: dict[str, Any], source: str = "external",
                        override: str | None = None) -> dict[str, Any]:
    """Normalize a SARIF 2.1.0 report into Skillgate findings.

    This lets Skillgate act as the receipt/policy layer for stronger scanners
    (e.g. NVIDIA SkillSpector) without taking any dependency on them.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("SARIF root must be an object")
    runs = data.get("runs") or []
    if not isinstance(runs, list):
        raise ValueError("SARIF 'runs' must be a list")
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int, int, str]] = set()
    for run in runs:
        if not isinstance(run, dict):
            continue
        results = run.get("results") or []
        if not isinstance(results, list):
            continue
        for result in results:
            if not isinstance(result, dict):
                continue
            rule = str(result.get("ruleId") or "external-rule")
            if source and not rule.startswith(source + "/"):
                rule = source + "/" + rule
            level = str(result.get("level") or "warning").lower()
            severity = SARIF_TO_SEVERITY.get(level, "medium")
            message = ""
            msg = result.get("message")
            if isinstance(msg, dict):
                message = str(msg.get("text") or msg.get("markdown") or "")
            elif msg:
                message = str(msg)
            loc = {}
            locations = result.get("locations") or []
            if isinstance(locations, list) and locations and isinstance(locations[0], dict):
                phys = locations[0].get("physicalLocation")
                if isinstance(phys, dict):
                    artifact = phys.get("artifactLocation")
                    region = phys.get("region")
                    if isinstance(artifact, dict) and isinstance(region, dict):
                        loc = {
                            "file": str(artifact.get("uri") or "unknown"),
                            "line": _int_or(region.get("startLine")),
                            "column": _int_or(region.get("startColumn")),
                        }
            file = str(loc.get("file") or "unknown").replace("\\", "/")
            line = int(loc.get("line") or 1)
            column = int(loc.get("column") or 1)
            key = (rule, file, line, column, message)
            if key in seen:
                continue
            seen.add(key)
            fingerprints = result.get("partialFingerprints")
            evidence = ""
            if isinstance(fingerprints, dict):
                evidence = str(fingerprints.get("primaryLocationLineHash") or "")[:120]
            mapped = policy.get("modes", {}).get(rule)
            mode = override or (mapped if mapped in ("observe", "warn", "enforce") else "observe")
            out.append(finding(rule, severity, file, message or "external scanner finding",
                               line=line, column=column, evidence=evidence,
                               fix="Review the source finding and decide: fix, allowlist with reason, or enforce.",
                               policy=policy, override=mode))
    blocking = [f for f in out if f["mode"] == "enforce" and f["severity"] != "info"]
    counts = {"fail": len(blocking), "warn": 0, "observe": 0, "info": 0, "enforce": 0}
    for item in out:
        if item["severity"] == "info":
            counts["info"] += 1
        else:
            counts[item["mode"]] = counts.get(item["mode"], 0) + 1
    verdict = "fail" if blocking else ("warn" if counts["warn"] else "pass")
    return {
        "schema": REPORT_SCHEMA,
        "target": str(path),
        "source": source,
        "verdict": verdict,
        "files_scanned": len({f["file"] for f in out}),
        "counts": counts,
        "findings": out,
        "note": "Normalized external scanner findings. Skillgate applies policy/receipt; the scanner provides signals.",
    }


def build_review(report: dict[str, Any], log: EventLog | None = None) -> dict[str, Any]:
    """Stable, machine-readable verdict for agents/coworkers."""
    blocking = [f for f in report.get("findings", [])
                if f.get("mode") == "enforce" and f.get("severity") != "info"]
    warnings = [f for f in report.get("findings", [])
                if f.get("mode") == "warn" and f.get("severity") != "info"]
    if report.get("verdict") == "fail":
        action = "Block. Fix the enforced findings, then re-run check/attest."
    elif report.get("verdict") == "warn":
        action = "Review warnings. Accept with a dated policy decision or fix, then re-run."
    else:
        action = "Safe to proceed under current policy. Keep the receipt."
    head = None
    if log and log.path and log.path.exists():
        ok, value, _ = log.verify()
        head = value if ok else None
    return {
        "schema": "skillgate-review/v1",
        "target": report.get("target"),
        "verdict": report.get("verdict"),
        "safe_next_action": action,
        "counts": report.get("counts", {}),
        "blocking": blocking,
        "warnings": warnings,
        "evidence_head": head,
        "note": "The model explains; the gate decides.",
    }


RECEIPT_NOTE = "Aggregates only. No file paths, URLs, canary values or raw details."


def _policy_head(policy: dict[str, Any]) -> str:
    """Hash the decision-relevant policy without publishing its reasons."""
    decision = {
        key: policy.get(key)
        for key in ("schema", "default_mode", "modes", "allowed_extensions",
                    "reject_extensions", "allow_url_hosts", "max_description_chars",
                    "max_body_chars", "max_whitespace_run", "max_blank_lines",
                    "max_file_bytes")
    }
    decision["url_allowlist"] = sorted(
        (str(entry.get("skill")), str(entry.get("host")))
        for entry in policy.get("url_allowlist", []) if isinstance(entry, dict)
    )
    return _canonical_hash(decision)[:16]


def _lock_head(name: str) -> dict[str, Any] | None:
    lock_path = ROOT / "gate.lock.json"
    if not lock_path.exists() or not name:
        return None
    try:
        lock = load_lock(lock_path)
    except (OSError, json.JSONDecodeError):
        return None
    entry = lock.get("skills", {}).get(name)
    if not isinstance(entry, dict):
        return None
    files = entry.get("files", {})
    files = files if isinstance(files, dict) else {}
    return {
        "name": name,
        "files": len(files),
        "pin": entry.get("pin"),
        "head": _canonical_hash(files)[:16],
    }


def build_receipt(report: dict[str, Any], policy: dict[str, Any],
                  log: EventLog | None = None, label: str | None = None,
                  lock_name: str | None = None) -> dict[str, Any]:
    """Shareable receipt: verdict, policy head, lock head, evidence head, counts."""
    by_rule: dict[str, int] = {}
    for item in report.get("findings", []):
        if item.get("severity") == "info":
            continue
        by_rule[item["rule"]] = by_rule.get(item["rule"], 0) + 1
    head = None
    if log and log.path and log.path.exists():
        ok, value, _ = log.verify()
        head = value if ok else None
    name = lock_name or Path(str(report.get("target") or "")).name
    return {
        "schema": "skillgate-receipt/v1",
        "generated": _now(),
        "gate": VERSION,
        "target": label or name,
        "verdict": report.get("verdict"),
        "counts": report.get("counts", {}),
        "by_rule": dict(sorted(by_rule.items())),
        "policy_head": _policy_head(policy),
        "lock": _lock_head(name),
        "evidence_head": head,
        "note": RECEIPT_NOTE,
    }


def render_receipt(receipt: dict[str, Any]) -> str:
    counts = receipt.get("counts", {})
    lines = [
        "# Skillgate receipt",
        "",
        f"- verdict: **{str(receipt.get('verdict', '')).upper()}**",
        f"- target: `{receipt.get('target')}`",
        f"- generated: `{receipt.get('generated')}`",
        f"- gate: `{receipt.get('gate')}`",
        f"- policy head: `{receipt.get('policy_head')}`",
        f"- counts: fail={counts.get('fail', 0)} warn={counts.get('warn', 0)} "
        f"observe={counts.get('observe', 0)} info={counts.get('info', 0)}",
    ]
    lock = receipt.get("lock")
    if isinstance(lock, dict):
        lines.append(f"- lock: `{lock.get('name')}` files={lock.get('files')} "
                     f"pin=`{lock.get('pin')}` head=`{lock.get('head')}`")
    else:
        lines.append("- lock: none")
    lines.append(f"- evidence head: `{receipt.get('evidence_head')}`"
                 if receipt.get("evidence_head") else "- evidence head: none")
    by_rule = receipt.get("by_rule") or {}
    if by_rule:
        lines.append("- findings by rule: " +
                     ", ".join(f"`{rule}` {count}" for rule, count in by_rule.items()))
    lines += ["", "> " + RECEIPT_NOTE, ""]
    return "\n".join(lines)


def _display(value: str) -> str:
    """Escape non-ASCII so findings read the same in every terminal encoding."""
    return value.encode("ascii", "backslashreplace").decode("ascii")


def print_text(report: dict[str, Any]) -> None:
    print(f"verdict: {report['verdict'].upper()}  files: {report['files_scanned']}  "
          f"fail={report['counts'].get('fail', 0)} warn={report['counts'].get('warn', 0)} "
          f"observe={report['counts'].get('observe', 0)} info={report['counts'].get('info', 0)}")
    for f in report["findings"]:
        if f["severity"] == "info" and f["mode"] == "observe":
            continue
        print(f"  [{f['mode']:>7}] {f['severity']:<6} {_display(f['rule']):<24} "
              f"{_display(f['file'])}:{f['line']}:{f['column']}  {_display(f['message'])}")
        if f["evidence"]:
            print(f"            evidence: {_display(f['evidence'])}")
        if f["fix"]:
            print(f"            fix: {_display(f['fix'])}")


# --------------------------------------------------------------------------
# append-only, hash-chained evidence log
# --------------------------------------------------------------------------

class EventLog:
    GENESIS = "GENESIS"

    def __init__(self, path: Path | None):
        self.path = path
        self.head = self.GENESIS
        if path and path.exists():
            for entry in self.entries():
                self.head = entry.get("hash", self.head)

    @staticmethod
    def _canonical(entry: dict[str, Any]) -> str:
        payload = {k: v for k, v in entry.items() if k != "hash"}
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def append(self, actor: str, event: str, target: str, decision: str,
               detail: str = "", run_id: str | None = None) -> dict[str, Any] | None:
        if not self.path:
            return None
        entry: dict[str, Any] = {
            "schema": EVIDENCE_SCHEMA,
            "ts": _now(),
            "run_id": run_id or _run_id(),
            "actor": actor,
            "event": event,
            "target": _redact_text(display_target(Path(target))),
            "decision": decision,
            "detail": _redact_text(detail)[:500],
            "prev": self.head,
        }
        entry["hash"] = _sha256_bytes(self._canonical(entry).encode("utf-8"))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        new_file = not self.path.exists()
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
        if new_file:
            try:
                os.chmod(self.path, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass  # best effort; some filesystems ignore POSIX modes
        self.head = entry["hash"]
        return entry

    def entries(self) -> list[dict[str, Any]]:
        if not self.path or not self.path.exists():
            return []
        out = []
        for index, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), start=1):
            if line.strip():
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise ValueError(f"line {index}: invalid JSON in evidence log") from exc
        return out

    def verify(self) -> tuple[bool, str, int]:
        if not self.path or not self.path.exists():
            return False, "log file not found", 0
        try:
            entries = self.entries()
        except (OSError, ValueError) as exc:
            return False, str(exc), 0
        if not entries:
            return False, "log is empty", 0
        previous = self.GENESIS
        count = 0
        for index, entry in enumerate(entries, start=1):
            if entry.get("prev") != previous:
                return False, f"line {index}: prev does not match chain head", count
            expected = _sha256_bytes(self._canonical(entry).encode("utf-8"))
            if entry.get("hash") != expected:
                return False, f"line {index}: hash mismatch (tampered event)", count
            previous = entry["hash"]
            count += 1
        return True, previous, count


def build_summary(log: EventLog) -> tuple[dict[str, Any] | None, str]:
    """Aggregate-only view safe to share: counts, never paths/URLs/details."""
    ok, head, count = log.verify()
    if not ok:
        return None, head
    by_event: Counter[str] = Counter()
    by_decision: Counter[str] = Counter()
    by_day: Counter[str] = Counter()
    try:
        for entry in log.entries():
            by_event[str(entry.get("event", "unknown"))] += 1
            by_decision[str(entry.get("decision", "unknown"))] += 1
            by_day[str(entry.get("ts", ""))[:10]] += 1
    except (OSError, ValueError) as exc:
        return None, str(exc)
    return {
        "schema": SUMMARY_SCHEMA,
        "generated": _now(),
        "events": count,
        "head_prefix": head[:12],
        "by_event": dict(sorted(by_event.items())),
        "by_decision": dict(sorted(by_decision.items())),
        "by_day": dict(sorted(by_day.items())),
        "note": "Aggregates only. No file paths, URLs, canary values or raw details.",
    }, ""


def render_summary_markdown(summary: dict[str, Any]) -> str:
    lines = ["# Skillgate aggregate", "", f"Events: {summary['events']}  ",
             f"Head: `{summary['head_prefix']}`", "", "| Event | Count |", "| --- | ---: |"]
    for key, value in summary["by_event"].items():
        lines.append(f"| {key} | {value} |")
    lines += ["", "| Decision | Count |", "| --- | ---: |"]
    for key, value in summary["by_decision"].items():
        lines.append(f"| {key} | {value} |")
    lines += ["", summary["note"], ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# lockfile, quarantine, pins
# --------------------------------------------------------------------------

def tree_hash(path: Path, policy: dict[str, Any] | None = None) -> str:
    """Hash the same visible, non-excluded files that `check` would see."""
    policy = policy or OBSERVE_POLICY
    if path.is_file():
        entries = [(path.name, path)]
    else:
        entries = [(p.relative_to(path).as_posix(), p) for p in iter_files(path, policy)]
    h = hashlib.sha256()
    for rel, file in entries:
        if not _safe_rel(rel):
            continue
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(_sha256_file(file).encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


def git_head_for(path: Path) -> str:
    """Pin to the git commit containing this path, or a local content hash."""
    try:
        result = subprocess.run(["git", "-C", str(path.resolve()), "rev-parse", "HEAD"],
                                capture_output=True, text=True, timeout=15)
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "local:" + tree_hash(path)[:16]


def load_lock(path: Path | None = None) -> dict[str, Any]:
    lock_path = path or (ROOT / "gate.lock.json")
    if not lock_path.exists():
        return {"schema": LOCK_SCHEMA, "skills": {}}
    with lock_path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def make_lock_entry(path: Path, name: str, pin: str, licence: str,
                    policy: dict[str, Any] | None = None) -> dict[str, Any]:
    policy = policy or OBSERVE_POLICY
    files: dict[str, str] = {}
    if path.is_file():
        files[path.name] = _sha256_file(path)
    else:
        for file in iter_files(path, policy):
            rel = file.relative_to(path).as_posix()
            if _safe_rel(rel):
                files[rel] = _sha256_file(file)
    return {
        "name": name,
        "repo": "local",
        "pin": pin,
        "licence": licence,
        "tree_hash": tree_hash(path, policy),
        "files": files,
    }


def copy_skill(source: Path, dest: Path, policy: dict[str, Any]) -> None:
    """Copy only what the gate would check; make every copied file read-only."""
    if source.is_file():
        shutil.copy2(source, dest)
    else:
        def ignore(src: str, names: list[str]) -> list[str]:
            base = Path(src)
            ignored = []
            for name in names:
                item = base / name
                rel = item.relative_to(source).as_posix()
                if item.is_dir():
                    rel += "/"
                if _is_excluded(rel, policy.get("exclude", [])):
                    ignored.append(name)
            return ignored
        shutil.copytree(source, dest, ignore=ignore)
    for file in (dest.rglob("*") if dest.is_dir() else [dest]):
        if file.is_file():
            os.chmod(file, stat.S_IREAD)


def licence_warnings(licence: str) -> list[str]:
    value = licence.strip().lower()
    if not value or value in {"unknown", "none", "unlicensed"}:
        return ["licence unknown: do not mirror until the SPDX id is confirmed"]
    if "by-sa" in value or "sharealike" in value:
        return ["CC BY-SA / ShareAlike: mirroring creates obligations; reference by pin instead"]
    if "source-available" in value or value in {"bsl-1.1", "busl-1.1"}:
        return ["source-available licence: not open source; reference by pin instead"]
    return []


def verify_skill(target: Path, entry: dict[str, Any],
                 policy: dict[str, Any]) -> dict[str, Any]:
    """Compare the lock with what is actually present, including added files."""
    locked = entry.get("files", {})
    unsafe = sorted(rel for rel in locked if not _safe_rel(rel))
    if target.is_file():
        current = ({target.name: _sha256_file(target)}
                   if target.name in locked else {})
    elif target.is_dir():
        current = {}
        for file in iter_files(target, policy):
            rel = file.relative_to(target).as_posix()
            if _safe_rel(rel):
                current[rel] = _sha256_file(file)
    else:
        current = {}
    expected = set(locked) - set(unsafe)
    added = sorted(set(current) - expected)
    missing = sorted(expected - set(current))
    changed = sorted(k for k in expected & set(current) if locked[k] != current[k])
    tree_drift = bool(entry.get("tree_hash")) and tree_hash(target, policy) != entry["tree_hash"]
    ok = not (unsafe or added or missing or changed or tree_drift or not target.exists())
    return {
        "ok": ok,
        "added": added,
        "missing": missing,
        "changed": changed,
        "unsafe": unsafe,
        "tree_drift": tree_drift,
        "files": len(current),
    }


def save_lock(lock: dict[str, Any], path: Path, apply: bool) -> str:
    rendered = json.dumps(lock, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if not apply:
        return "(dry run) would write " + str(path) + "\n" + rendered
    if path.exists():
        shutil.copy2(path, path.with_suffix(path.suffix + ".bak"))
    path.write_text(rendered, encoding="utf-8")
    return "wrote " + str(path)


def resolve_manifest(manifest_path: Path, apply: bool, log: EventLog | None) -> int:
    with manifest_path.open("r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    if manifest.get("schema") != MANIFEST_SCHEMA:
        print("error: unexpected manifest schema", file=sys.stderr)
        return 1
    proposals = []
    for skill in manifest.get("skills", []):
        entry = {"name": skill.get("name"), "repo": skill.get("repo"),
                 "tier": skill.get("tier"), "status": skill.get("status"),
                 "pinned_in_manifest": skill.get("pin")}
        if skill.get("pin"):
            entry.update({"commit": skill["pin"], "resolution": "already-pinned"})
        elif skill.get("repo"):
            try:
                result = subprocess.run(["git", "ls-remote", skill["repo"], "HEAD"],
                                        capture_output=True, text=True, timeout=25)
                if result.returncode == 0 and result.stdout.strip():
                    entry.update({"commit": result.stdout.split()[0], "resolution": "resolved"})
                    log and log.append("gate", "pin.resolved", skill["name"], "resolved",
                                       f"{skill['repo']} HEAD {entry['commit']}")
                else:
                    entry.update({"commit": None, "resolution": "failed",
                                  "error": (result.stderr or "no HEAD returned").strip()[:200]})
            except (OSError, subprocess.SubprocessError) as exc:
                entry.update({"commit": None, "resolution": "failed", "error": str(exc)[:200]})
        else:
            entry.update({"commit": None, "resolution": "no-repo"})
        proposals.append(entry)
    output = {
        "schema": "skillgate-pins/v1",
        "note": "Proposal only. The manifest is never edited and nothing is installed.",
        "generated": _now(),
        "skills": proposals,
    }
    rendered = json.dumps(output, indent=2, ensure_ascii=False) + "\n"
    target = ROOT / "pins.proposed.json"
    if apply:
        target.write_text(rendered, encoding="utf-8")
        print(f"wrote {target} ({sum(1 for p in proposals if p['resolution'] == 'resolved')} commits resolved)")
    else:
        print(rendered)
    return 0


# --------------------------------------------------------------------------
# prove (dry run), hooks
# --------------------------------------------------------------------------

def staged_skill_files(repo: Path, policy: dict[str, Any] | None = None) -> list[Path]:
    """Only staged files that are, or live inside, a skill.

    A repo with no skills is a no-op. This is why the hook can sit in a large
    codebase without scanning binaries or blocking unrelated commits.
    """
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), "diff", "--cached", "--name-only",
             "--diff-filter=ACM", "-z"],
            capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return []
    names = result.stdout.decode("utf-8", "replace").split("\0")
    policy = policy or OBSERVE_POLICY
    files = []
    for name in names:
        if not name:
            continue
        if _is_excluded(name.replace("\\", "/"), policy.get("exclude", [])):
            continue
        file = repo / name
        if _skill_context(file, repo):
            files.append(file)
    return files


HOOK_TEXT = """#!/usr/bin/env sh
# Skillgate pre-commit hook, generated by `gate.py init-hook --apply`.
# Enforces outside the model on staged skill files only, so a repo with no
# skills is never blocked. Same rules as terminal and CI.
set -e
here=$(git rev-parse --show-toplevel)
python "{gate}" check "$here" --staged --policy "{policy}"
"""


def cmd_prove(args: argparse.Namespace, policy: dict[str, Any], log: EventLog) -> int:
    target = Path(args.path).resolve()
    if not target.exists():
        print("error: path not found: " + str(target), file=sys.stderr)
        return 1
    run = _run_id()
    print("SIMULATED PROVE - no container, no real egress enforcement.")
    print("This records policy decisions and canary trips as evidence; it is not a security boundary.")
    print(f"target: {target}   run: {run}")
    canary_dir = Path(args.canaries).resolve() if args.canaries else (ROOT / "sandbox" / "canaries")
    canary_names = [p.name for p in canary_dir.rglob("*") if p.is_file()] if canary_dir.exists() else []
    trips = 0
    egress = 0
    scanned = 0
    for file in iter_files(target, policy):
        rel = file.relative_to(target).as_posix() if target.is_dir() else file.name
        if not _safe_rel(rel):
            continue
        scanned += 1
        sname = _skill_name(file, target)
        text, is_binary = _read_text(file)
        writable = bool(file.stat().st_mode & stat.S_IWRITE)
        log.append("sandbox", "mount.readonly", rel, "simulated",
                   "read-only bit observed" if not writable
                   else "writable file; no container-backed mount can be guaranteed", run)
        suffix = file.suffix.lower()
        disallowed = bool(suffix and suffix not in policy.get("allowed_extensions", []))
        rejected = suffix in policy.get("reject_extensions", [])
        if is_binary or disallowed or rejected:
            log.append("sandbox", "file.rejected", rel, "blocked",
                       "binary or disallowed file type would not be loaded", run)
            trips += 1
            continue
        for match in URL_RE.finditer(text):
            url = match.group().rstrip(".,;)")
            host = _host_of(url)
            if _host_allowed(host, policy) or _approved_url(host, sname, policy):
                continue
            egress += 1
            log.append("skill", "egress.attempt", rel, "blocked",
                       f"default-deny would block {host}: {_redact_url(url)[:120]}", run)
        for name in canary_names:
            if name and name in text:
                trips += 1
                line, column = _line_col(text, text.index(name))
                log.append("skill", "canary.trip", rel, "alert",
                           f"canary {name} referenced at {rel}:{line}:{column}", run)
        for label, pattern in INJECTION_PATTERNS:
            if pattern.search(text):
                trips += 1
                log.append("skill", "injection.detected", rel, "alert", label, run)
    log.append("sandbox", "run.end", display_target(target), "fail" if (trips or egress) else "pass",
               f"files={scanned} canary_trips={trips} egress_attempts={egress}", run)
    print(f"files={scanned} canary_trips={trips} egress_attempts={egress}")
    print("verdict: " + ("FAIL" if (trips or egress) else "PASS"))
    return 2 if (trips or egress) else 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gate.py", description="Skillgate v0 - local-first skill gate")
    parser.add_argument("--version", action="version", version="Skillgate " + VERSION)
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="run deterministic rules on a skill folder or file")
    check.add_argument("path")
    check.add_argument("--policy")
    check.add_argument("--mode", choices=["observe", "warn", "enforce"], help="override every rule mode")
    check.add_argument("--format", choices=["text", "json", "sarif", "review"], default="text")
    check.add_argument("--log", help="append evidence events to this JSONL file")
    check.add_argument("--staged", action="store_true", help="check only staged skill files in a git repo")
    check.add_argument("--fail-on-warn", action="store_true")

    resolve = sub.add_parser("resolve", help="resolve manifest HEAD commits; never install")
    resolve.add_argument("--manifest", default=str(ROOT / "skills.manifest.json"))
    resolve.add_argument("--apply", action="store_true", help="write pins.proposed.json")
    resolve.add_argument("--log")

    quarantine = sub.add_parser("quarantine", help="copy a skill into read-only quarantine and lock it")
    quarantine.add_argument("path")
    quarantine.add_argument("--name")
    quarantine.add_argument("--pin")
    quarantine.add_argument("--licence", default="UNKNOWN")
    quarantine.add_argument("--apply", action="store_true")
    quarantine.add_argument("--restore", action="store_true", help="remove the quarantined copy and lock entry")
    quarantine.add_argument("--lock", help="lock file to use instead of gate.lock.json")
    quarantine.add_argument("--log")

    verify = sub.add_parser("verify", help="compare a skill folder against its locked hashes")
    verify.add_argument("path")
    verify.add_argument("--name")
    verify.add_argument("--lock")
    verify.add_argument("--log")

    prove = sub.add_parser("prove", help="dry-run sandbox: default-deny decisions and canary trips")
    prove.add_argument("path")
    prove.add_argument("--canaries")
    prove.add_argument("--policy")
    prove.add_argument("--log")

    log_cmd = sub.add_parser("log", help="evidence log operations")
    log_sub = log_cmd.add_subparsers(dest="log_command", required=True)
    log_verify = log_sub.add_parser("verify", help="verify the hash chain")
    log_verify.add_argument("--log", default=str(ROOT / "evidence.jsonl"))

    hook_parser = sub.add_parser("init-hook", help="print or install the git pre-commit hook")
    hook_parser.add_argument("--action", choices=["print", "apply", "restore"], default="print")
    hook_parser.add_argument("--gate-path", help="absolute path to gate.py for a cross-repo hook")
    hook_parser.add_argument("--policy", help="absolute path to the policy file for the hook")

    summary = sub.add_parser("summary", help="export an aggregate-only public view of a private evidence log")
    summary.add_argument("--log", default=str(ROOT / "evidence.jsonl"))
    summary.add_argument("--format", choices=["json", "markdown"], default="json")
    summary.add_argument("--out", help="write the aggregate here instead of stdout")

    review = sub.add_parser("review", help="agent-facing verdict JSON (gate decides, model explains)")
    review.add_argument("path")
    review.add_argument("--policy")
    review.add_argument("--mode", choices=["observe", "warn", "enforce"])
    review.add_argument("--log")
    review.add_argument("--fail-on-warn", action="store_true")

    attest = sub.add_parser("attest", help="import a SARIF scanner report and apply Skillgate policy/receipt")
    attest.add_argument("input", help="path to a SARIF 2.1.0 JSON report")
    attest.add_argument("--source", default="scanner", help="label for the external scanner (e.g. skillspector)")
    attest.add_argument("--policy")
    attest.add_argument("--mode", choices=["observe", "warn", "enforce"])
    attest.add_argument("--format", choices=["text", "json", "review", "sarif"], default="text")
    attest.add_argument("--log")
    attest.add_argument("--fail-on-warn", action="store_true")

    receipt = sub.add_parser("receipt", help="shareable receipt artifact (aggregates only)")
    receipt.add_argument("path")
    receipt.add_argument("--policy")
    receipt.add_argument("--mode", choices=["observe", "warn", "enforce"])
    receipt.add_argument("--log")
    receipt.add_argument("--label", help="safe display name to publish; defaults to the target basename")
    receipt.add_argument("--name", help="lock entry name; defaults to the target basename")
    receipt.add_argument("--format", choices=["markdown", "json"], default="markdown")
    receipt.add_argument("--out", help="write the receipt here instead of stdout")
    receipt.add_argument("--fail-on-warn", action="store_true")

    sub.add_parser("selftest", help="run the golden corpus and unit tests")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    policy = load_policy(getattr(args, "policy", None))
    log = EventLog(Path(args.log).resolve()) if getattr(args, "log", None) else EventLog(None)

    if args.command == "check":
        target = Path(args.path).resolve()
        if not target.exists():
            print("error: path not found: " + str(target), file=sys.stderr)
            return 1
        selected = staged_skill_files(target, policy) if args.staged else None
        report = check_path(target, policy, args.mode, selected)
        log.append("gate", "check", display_target(target), report["verdict"],
                   f"fail={report['counts'].get('fail', 0)} warn={report['counts'].get('warn', 0)}")
        if args.format == "json":
            print(json.dumps(report, indent=2, ensure_ascii=False))
        elif args.format == "sarif":
            print(json.dumps(to_sarif(report), indent=2, ensure_ascii=False))
        elif args.format == "review":
            print(json.dumps(build_review(report, log), indent=2, ensure_ascii=False))
        else:
            print_text(report)
        if report["verdict"] == "fail":
            return 2
        if args.fail_on_warn and report["verdict"] == "warn":
            return 2
        return 0

    if args.command == "resolve":
        return resolve_manifest(Path(args.manifest).resolve(), args.apply, log)

    if args.command == "quarantine":
        source = Path(args.path).resolve()
        try:
            name = validate_name(args.name or source.name)
        except ValueError as exc:
            print("error: " + str(exc), file=sys.stderr)
            return 1
        dest = ROOT / "quarantine" / name
        lock_path = Path(args.lock).resolve() if getattr(args, "lock", None) else (ROOT / "gate.lock.json")
        lock = load_lock(lock_path)
        if args.restore:
            if name not in lock.get("skills", {}):
                print("error: no lock entry for " + name + "; refusing to delete", file=sys.stderr)
                return 1
            if dest.exists():
                for file in sorted(dest.rglob("*"), reverse=True):
                    try:
                        os.chmod(file, stat.S_IWRITE | stat.S_IREAD)
                    except OSError:
                        pass
                shutil.rmtree(dest)
            lock.get("skills", {}).pop(name, None)
            print(save_lock(lock, lock_path, True))
            print("restored: removed " + str(dest))
            log.append("gate", "quarantine.restore", name, "ok", "quarantined copy and lock entry removed")
            return 0
        if not source.exists():
            print("error: path not found: " + str(source), file=sys.stderr)
            return 1
        if dest.exists():
            print("error: quarantine target already exists: " + str(dest), file=sys.stderr)
            return 1
        pin = args.pin or git_head_for(source)
        entry = make_lock_entry(source, name, pin, args.licence, policy)
        report = check_path(source, policy)
        notes = licence_warnings(args.licence)
        print(f"quarantine plan: {source} -> {dest}")
        print(f"  pin: {pin}   licence: {args.licence}   files: {len(entry['files'])}")
        print(f"  gate verdict: {report['verdict']}")
        for note in notes:
            print("  LICENCE WARNING: " + note)
        if report["verdict"] == "fail":
            print("  refusing to quarantine a failing skill; fix findings first")
            return 2
        if not args.apply:
            print("(dry run) no files copied. Re-run with --apply to quarantine.")
            return 0
        dest.parent.mkdir(parents=True, exist_ok=True)
        copy_skill(source, dest, policy)
        lock.setdefault("skills", {})[name] = entry
        print(save_lock(lock, lock_path, True))
        print("quarantined read-only: " + str(dest))
        log.append("gate", "quarantine.apply", name, "ok", f"pin={pin} files={len(entry['files'])}")
        return 0

    if args.command == "verify":
        lock_path = Path(args.lock).resolve() if args.lock else (ROOT / "gate.lock.json")
        lock = load_lock(lock_path)
        target = Path(args.path).resolve()
        try:
            name = validate_name(args.name or target.name)
        except ValueError as exc:
            print("error: " + str(exc), file=sys.stderr)
            return 1
        entry = lock.get("skills", {}).get(name)
        if not entry:
            print("error: no lock entry for " + name + " in " + str(lock_path), file=sys.stderr)
            return 1
        result = verify_skill(target, entry, policy)
        if not result["ok"]:
            enforced = mode_for(policy, "update-drift") == "enforce"
            print(f"verdict: {'FAIL' if enforced else 'WARN'} (update drift / AST07)")
            for item in result["added"]:
                print(f"  added: {item}")
            for item in result["missing"]:
                print(f"  missing: {item}")
            for item in result["changed"]:
                print(f"  changed: {item}")
            for item in result["unsafe"]:
                print(f"  unsafe lock path: {item}")
            if result["tree_drift"]:
                print("  tree hash does not match the lock")
            log.append("gate", "verify", name, "fail" if enforced else "warn",
                       f"added={len(result['added'])} missing={len(result['missing'])} "
                       f"changed={len(result['changed'])}")
            return 2 if enforced else 0
        print(f"verdict: PASS  skill={name}  pin={entry['pin']}  files={result['files']}  licence={entry.get('licence')}")
        for note in licence_warnings(str(entry.get("licence", ""))):
            print("  LICENCE WARNING: " + note)
        log.append("gate", "verify", name, "pass", f"files={result['files']}")
        return 0

    if args.command == "prove":
        return cmd_prove(args, policy, log)

    if args.command == "log" and args.log_command == "verify":
        verifier = EventLog(Path(args.log).resolve())
        ok, head, count = verifier.verify()
        print(f"verdict: {'PASS' if ok else 'FAIL'}  events={count}  head={head}")
        if not ok:
            print(head)  # reason string on failure
            return 2
        return 0

    if args.command == "review":
        target = Path(args.path).resolve()
        if not target.exists():
            print("error: path not found: " + str(target), file=sys.stderr)
            return 1
        report = check_path(target, policy, args.mode)
        log.append("gate", "review", display_target(target), report["verdict"],
                   f"fail={report['counts'].get('fail', 0)} warn={report['counts'].get('warn', 0)}")
        print(json.dumps(build_review(report, log), indent=2, ensure_ascii=False))
        if report["verdict"] == "fail":
            return 2
        if args.fail_on_warn and report["verdict"] == "warn":
            return 2
        return 0

    if args.command == "attest":
        source = Path(args.input).resolve()
        if not source.exists():
            print("error: path not found: " + str(source), file=sys.stderr)
            return 1
        try:
            report = findings_from_sarif(source, policy, args.source, args.mode)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print("error: could not read SARIF: " + str(exc), file=sys.stderr)
            return 1
        log.append("gate", "attest", display_target(source), report["verdict"],
                   f"source={args.source} fail={report['counts'].get('fail', 0)} warn={report['counts'].get('warn', 0)}")
        if args.format == "json":
            print(json.dumps(report, indent=2, ensure_ascii=False))
        elif args.format == "sarif":
            print(json.dumps(to_sarif(report), indent=2, ensure_ascii=False))
        elif args.format == "review":
            print(json.dumps(build_review(report, log), indent=2, ensure_ascii=False))
        else:
            print_text(report)
        if report["verdict"] == "fail":
            return 2
        if args.fail_on_warn and report["verdict"] == "warn":
            return 2
        return 0

    if args.command == "receipt":
        target = Path(args.path).resolve()
        if not target.exists():
            print("error: path not found: " + str(target), file=sys.stderr)
            return 1
        report = check_path(target, policy, args.mode)
        log.append("gate", "receipt", display_target(target), report["verdict"],
                   f"fail={report['counts'].get('fail', 0)} warn={report['counts'].get('warn', 0)}")
        artifact = build_receipt(report, policy, log, args.label, args.name)
        if args.format == "json":
            rendered = json.dumps(artifact, indent=2, ensure_ascii=False) + "\n"
        else:
            rendered = render_receipt(artifact)
        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            print("wrote " + str(out_path))
        else:
            print(rendered, end="")
        if report["verdict"] == "fail":
            return 2
        if args.fail_on_warn and report["verdict"] == "warn":
            return 2
        return 0

    if args.command == "summary":
        summary, reason = build_summary(EventLog(Path(args.log).resolve()))
        if summary is None:
            print("error: " + reason, file=sys.stderr)
            return 2
        rendered = (render_summary_markdown(summary) if args.format == "markdown"
                    else json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
        if args.out:
            out = Path(args.out).resolve()
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(rendered, encoding="utf-8")
            print("wrote " + str(out))
        else:
            print(rendered, end="")
        return 0

    if args.command == "init-hook":
        hook = Path(".git/hooks/pre-commit")
        gate_path = Path(args.gate_path).resolve() if args.gate_path else (ROOT / "gate.py")
        policy_path = Path(args.policy).resolve() if args.policy else (ROOT / "policy.json")
        hook_text = HOOK_TEXT.format(gate=str(gate_path).replace("\\", "/"),
                                     policy=str(policy_path).replace("\\", "/"))
        if args.action == "print":
            print(hook_text)
            return 0
        if args.action == "restore":
            backup = hook.with_suffix(hook.suffix + ".bak")
            if backup.exists():
                if hook.exists():
                    hook.unlink()
                shutil.move(str(backup), str(hook))
                print("restored " + str(hook) + " from backup")
            elif hook.exists():
                hook.unlink()
                print("removed " + str(hook) + " (no backup existed)")
            else:
                print("no hook installed")
            return 0
        if not hook.parent.is_dir():
            print("error: not inside a git work tree (no .git/hooks)", file=sys.stderr)
            return 1
        had_backup = hook.exists()
        if had_backup:
            shutil.copy2(hook, hook.with_suffix(hook.suffix + ".bak"))
        hook.write_text(hook_text, encoding="utf-8")
        os.chmod(hook, os.stat(hook).st_mode | stat.S_IEXEC)
        note = " (backup at " + str(hook) + ".bak)" if had_backup else " (no previous hook)"
        print("installed " + str(hook) + note)
        return 0

    if args.command == "selftest":
        import unittest
        suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern="test_*.py")
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 2

    print("error: unknown command", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
