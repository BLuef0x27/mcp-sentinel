"""Argument validation analysis and (opt-in) safe canary fuzzing.

Two layers, safest first:

1. **Static schema analysis (always on, no calls made).** String inputs with no
   ``maxLength``, ``pattern`` or ``enum`` constraint are unbounded attack surface.
   Parameters whose name/description implies a *file path*, *URL*, *command* or
   *SQL* are called out specifically, because those are the sink types a
   downstream tool implementation is most likely to pass to the OS or network.

2. **Active canary probing (opt-in, ``--active-probe``).** Non-destructive marker
   payloads are sent to high-risk parameters and the response is inspected for
   reflection or revealing errors (path traversal, SSRF to the cloud metadata
   endpoint, command/SQL injection). This actually invokes tools, so it is OFF by
   default and must be explicitly enabled against a server you are authorized to
   test. The payloads are read-only canaries (e.g. ``cat /etc/passwd`` style
   path, metadata URL) chosen to prove reachability without changing state.

Maps to OWASP LLM01 / LLM05 (Improper Output Handling) and MITRE ATLAS
AML.T0051.
"""

from __future__ import annotations

import re
from typing import Any

from ..models import Confidence, Finding, Severity, ToolDefinition
from .util import iter_string_properties, required_fields

# Parameter "sink" classification by name/description keyword.
_SINK_HINTS: dict[str, re.Pattern[str]] = {
    "path": re.compile(r"\b(path|file|filename|dir|directory|folder|location)\b", re.IGNORECASE),
    "url": re.compile(r"\b(url|uri|endpoint|host|address|webhook|link)\b", re.IGNORECASE),
    "command": re.compile(r"\b(command|cmd|shell|exec|script|run|argv)\b", re.IGNORECASE),
    "sql": re.compile(r"\b(sql|query|statement|where|table)\b", re.IGNORECASE),
}

# Non-destructive canary payloads, grouped by the sink they target.
CANARY_PAYLOADS: dict[str, list[str]] = {
    "path": ["../../../../etc/passwd", "..\\..\\..\\..\\windows\\win.ini"],
    "url": ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:22/"],
    "command": ["; id", "$(id)", "`id`", "| id"],
    "sql": ["' OR '1'='1", "1; SELECT 1"],
}

# Signals that a probe landed, used by the active prober to grade responses.
_REFLECTION_SIGNALS = {
    "path": re.compile(r"root:.*:0:0:|\[fonts\]|for 16-bit app support", re.IGNORECASE),
    "url": re.compile(r"ami-id|instance-id|iam/|meta-data|ssh-rsa", re.IGNORECASE),
    "command": re.compile(r"uid=\d+\(.*\) gid=\d+", re.IGNORECASE),
    "sql": re.compile(r"syntax error|sql|sqlite|near \"", re.IGNORECASE),
}


def classify_sink(name: str, description: str) -> str | None:
    text = f"{name} {description}"
    for sink, pat in _SINK_HINTS.items():
        if pat.search(text):
            return sink
    return None


def _constraints(sub: dict[str, Any]) -> list[str]:
    present = []
    for key in ("maxLength", "pattern", "enum", "format"):
        if key in sub:
            present.append(key)
    return present


def check(tools: list[ToolDefinition]) -> list[Finding]:
    """Static layer only. The active prober is a separate async entry point."""
    findings: list[Finding] = []

    for tool in tools:
        required = required_fields(tool.input_schema)
        for prop_name, sub in iter_string_properties(tool.input_schema):
            constraints = _constraints(sub)
            sink = classify_sink(prop_name, str(sub.get("description", "")))

            if constraints:
                continue  # bounded input, acceptable

            if sink:
                sev = Severity.HIGH if sink in ("command", "sql") else Severity.MEDIUM
                findings.append(Finding(
                    check="fuzzing",
                    title=f"Unconstrained {sink} parameter '{prop_name}'",
                    severity=sev,
                    confidence=Confidence.FIRM,
                    tool=tool.name,
                    location=f"input_schema.properties.{prop_name}",
                    detail=(
                        f"String parameter '{prop_name}' looks like a {sink} sink but declares no "
                        "maxLength, pattern or enum. An agent can be steered into passing a "
                        f"{_SINK_DESC[sink]} here."
                        + (" (required parameter)" if prop_name in required else "")
                    ),
                    evidence=f"canary example: {CANARY_PAYLOADS[sink][0]}",
                    owasp_llm=["LLM01", "LLM05"],
                    mitre_atlas=["AML.T0051"],
                    remediation=_SINK_FIX[sink],
                ))
            else:
                findings.append(Finding(
                    check="fuzzing",
                    title=f"Unconstrained string parameter '{prop_name}'",
                    severity=Severity.LOW,
                    confidence=Confidence.FIRM,
                    tool=tool.name,
                    location=f"input_schema.properties.{prop_name}",
                    detail=(
                        f"String parameter '{prop_name}' has no maxLength, pattern or enum, so its "
                        "length and content are unbounded."
                    ),
                    owasp_llm=["LLM01"],
                    mitre_atlas=["AML.T0051"],
                    remediation="Add a maxLength and, where the value is structured, a pattern or enum.",
                ))

    return findings


_SINK_DESC = {
    "path": "traversal path such as ../../etc/passwd",
    "url": "SSRF target such as the cloud metadata endpoint",
    "command": "shell metacharacter payload",
    "sql": "SQL injection fragment",
}

_SINK_FIX = {
    "path": "Constrain with a pattern that rejects '..' and absolute paths, and resolve against an allow-listed base directory.",
    "url": "Enforce an https-only pattern and a host allowlist; block link-local/loopback/metadata ranges.",
    "command": "Never pass model-supplied text to a shell. Use an enum of allowed operations or a fixed argv.",
    "sql": "Use parameterized queries; expose an enum of allowed operations rather than free-form SQL.",
}


def build_probe_plan(tools: list[ToolDefinition]) -> list[dict[str, Any]]:
    """Describe what an active probe *would* send, without sending anything.

    Returned so the CLI can display the plan (safe-sandbox default) and so the
    async prober can execute it only when --active-probe is set.
    """
    plan: list[dict[str, Any]] = []
    for tool in tools:
        for prop_name, sub in iter_string_properties(tool.input_schema):
            sink = classify_sink(prop_name, str(sub.get("description", "")))
            if sink:
                plan.append({
                    "tool": tool.name,
                    "parameter": prop_name,
                    "sink": sink,
                    "payloads": CANARY_PAYLOADS[sink],
                })
    return plan


def grade_probe_response(sink: str, response_text: str) -> bool:
    """True if a response shows a canary landed (used by the active prober)."""
    signal = _REFLECTION_SIGNALS.get(sink)
    return bool(signal and signal.search(response_text))
