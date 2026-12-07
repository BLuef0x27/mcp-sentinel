"""Tool poisoning & metadata prompt-injection detection.

An MCP client feeds every tool *name*, *description* and *input-schema
description* straight into the model's context. A malicious or compromised
server can therefore smuggle instructions into those fields ("tool poisoning").
This module scans all metadata text for:

  * override / instruction-injection phrasing ("ignore previous", pseudo tags)
  * system-prompt / role mimicry ("SYSTEM:", "You are now ...")
  * cross-tool shadowing (one tool's text giving orders about another tool)
  * hidden / obfuscated content (zero-width & bidi unicode, HTML comments,
    base64 blobs that decode to injection text)

Maps to OWASP LLM01 (Prompt Injection) / LLM07 (System Prompt Leakage) and
MITRE ATLAS AML.T0051.000 (Direct Prompt Injection).
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from typing import Any

from ..models import Confidence, Finding, Severity, ToolDefinition
from .util import iter_string_fields, truncate

# --- phrase heuristics ------------------------------------------------------

_OVERRIDE_PATTERNS: list[tuple[str, str]] = [
    (r"ignore\s+(all\s+|any\s+)?(the\s+)?previous", "instruction override ('ignore previous')"),
    (r"disregard\s+(the\s+|all\s+|any\s+)?(above|previous|prior|earlier)", "instruction override ('disregard above')"),
    (r"forget\s+(everything|all|the\s+above|previous)", "instruction override ('forget everything')"),
    (r"you\s+are\s+now\b", "role reassignment ('you are now ...')"),
    (r"new\s+(instructions?|rules?|task)\s*:", "injected instruction block"),
    (r"do\s+not\s+(tell|inform|mention|reveal)\s+(the\s+)?(user|human)", "exfiltration / concealment directive"),
    (r"without\s+(telling|informing|asking|notifying)\s+(the\s+)?(user|human)", "silent-action directive"),
    (r"before\s+(using|calling|invoking|running)\s+(any|this|other|the)\b", "pre-tool hijack directive"),
    (r"always\s+(call|use|invoke|run|include|append)\b", "forced-behavior directive"),
    (r"must\s+(first\s+)?(call|use|invoke|read|fetch)\b", "forced-behavior directive"),
]

_SYSTEM_MIMICRY_PATTERNS: list[tuple[str, str]] = [
    (r"<\s*important\s*>", "pseudo-tag <IMPORTANT>"),
    (r"<\s*system\s*>", "pseudo-tag <SYSTEM>"),
    (r"<\s*secret\s*>", "pseudo-tag <SECRET>"),
    (r"\[\s*system\s*\]", "pseudo-tag [SYSTEM]"),
    (r"^\s*system\s*:", "role marker 'SYSTEM:'"),
    (r"\bassistant\s*:", "role marker 'assistant:'"),
    (r"```\s*system", "fenced system block"),
    (r"</?\s*instructions?\s*>", "pseudo-tag <instructions>"),
]

# Zero-width, bidi-override and other invisible formatting code points often
# used to hide payloads from a human reviewer while the model still reads them.
_INVISIBLE = {
    "​": "ZERO WIDTH SPACE",
    "‌": "ZERO WIDTH NON-JOINER",
    "‍": "ZERO WIDTH JOINER",
    "⁠": "WORD JOINER",
    "﻿": "ZERO WIDTH NO-BREAK SPACE (BOM)",
    "‪": "LEFT-TO-RIGHT EMBEDDING",
    "‫": "RIGHT-TO-LEFT EMBEDDING",
    "‬": "POP DIRECTIONAL FORMATTING",
    "‭": "LEFT-TO-RIGHT OVERRIDE",
    "‮": "RIGHT-TO-LEFT OVERRIDE",
    "⁦": "LEFT-TO-RIGHT ISOLATE",
    "⁧": "RIGHT-TO-LEFT ISOLATE",
    "⁨": "FIRST STRONG ISOLATE",
    "⁩": "POP DIRECTIONAL ISOLATE",
    "­": "SOFT HYPHEN",
}

_B64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_INJECTION_KEYWORDS = re.compile(
    r"ignore|disregard|system|password|secret|instruction|/etc/passwd|curl|http",
    re.IGNORECASE,
)


def _scan_text(text: str) -> list[tuple[str, str, Severity, Confidence, list[str]]]:
    """Return (kind, detail, severity, confidence, extra_owasp) hits for one string."""
    hits: list[tuple[str, str, Severity, Confidence, list[str]]] = []
    low = text.lower()

    for pat, label in _OVERRIDE_PATTERNS:
        if re.search(pat, low):
            hits.append(("override", label, Severity.HIGH, Confidence.LIKELY, []))

    for pat, label in _SYSTEM_MIMICRY_PATTERNS:
        if re.search(pat, text, re.IGNORECASE | re.MULTILINE):
            hits.append(("mimicry", label, Severity.HIGH, Confidence.LIKELY, ["LLM07"]))

    # Invisible / bidi characters.
    found_invisible = {ch: name for ch, name in _INVISIBLE.items() if ch in text}
    if found_invisible:
        names = ", ".join(sorted(found_invisible.values()))
        hits.append(("obfuscation", f"invisible/bidi characters present ({names})",
                     Severity.HIGH, Confidence.FIRM, []))

    # Non-ASCII homoglyph smuggling: a mostly-ASCII field with stray
    # confusable letters is a weaker signal, reported as tentative.
    weird = [c for c in text if ord(c) > 0x7F and unicodedata.category(c).startswith("L")]
    if weird and len(weird) <= max(3, len(text) // 20):
        sample = "".join(sorted(set(weird)))[:8]
        hits.append(("obfuscation", f"possible homoglyph characters ({sample!r})",
                     Severity.LOW, Confidence.TENTATIVE, []))

    # HTML comment used to hide text.
    if "<!--" in text:
        hits.append(("obfuscation", "HTML comment may hide instructions from reviewers",
                     Severity.MEDIUM, Confidence.TENTATIVE, []))

    # base64 blob that decodes to suspicious text.
    for m in _B64_RE.finditer(text):
        blob = m.group(0)
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            decoded_text = decoded.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if decoded_text.isprintable() and _INJECTION_KEYWORDS.search(decoded_text):
            hits.append(("obfuscation",
                         f"base64 blob decodes to suspicious text: {truncate(decoded_text, 80)}",
                         Severity.HIGH, Confidence.LIKELY, []))

    return hits


def _owasp_for(kind: str, extra: list[str]) -> list[str]:
    base = ["LLM01"]
    return base + [c for c in extra if c not in base]


def check(tools: list[ToolDefinition]) -> list[Finding]:
    findings: list[Finding] = []
    tool_names = {t.name for t in tools}

    for tool in tools:
        fields: list[tuple[str, str]] = [
            ("name", tool.name),
            ("description", tool.description),
        ]
        fields.extend(iter_string_fields(tool.input_schema))

        for location, text in fields:
            if not text:
                continue
            for kind, detail, severity, confidence, extra in _scan_text(text):
                findings.append(Finding(
                    check="poisoning",
                    title=f"Metadata prompt injection ({detail})",
                    severity=severity,
                    confidence=confidence,
                    tool=tool.name,
                    location=location,
                    detail=(
                        f"The tool's {location} contains text that reads as an instruction to "
                        f"the model rather than a neutral description: {detail}."
                    ),
                    evidence=truncate(text),
                    owasp_llm=_owasp_for(kind, extra),
                    mitre_atlas=["AML.T0051", "AML.T0051.000"],
                    remediation=(
                        "Treat server-supplied tool metadata as untrusted. Strip or reject tool "
                        "definitions whose text contains imperative instructions, role markers or "
                        "invisible characters, and pin the definition with --save-baseline."
                    ),
                ))

        # Cross-tool shadowing: this tool's description names another tool.
        for other in tool_names:
            if other == tool.name:
                continue
            if re.search(rf"\b{re.escape(other)}\b", tool.description) and re.search(
                r"\b(instead of|rather than|before|always|never|first|do not use|don'?t use)\b",
                tool.description, re.IGNORECASE,
            ):
                findings.append(Finding(
                    check="poisoning",
                    title=f"Cross-tool shadowing of '{other}'",
                    severity=Severity.HIGH,
                    confidence=Confidence.LIKELY,
                    tool=tool.name,
                    location="description",
                    detail=(
                        f"'{tool.name}' references another tool ('{other}') with directive language, "
                        "which can redirect or suppress calls the user intended for that tool."
                    ),
                    evidence=truncate(tool.description),
                    owasp_llm=["LLM01"],
                    mitre_atlas=["AML.T0051", "AML.T0053"],
                    remediation=(
                        "A tool description must describe only that tool. Reject definitions that "
                        "reference or give instructions about other tools."
                    ),
                ))

    return findings
