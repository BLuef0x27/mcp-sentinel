"""Excessive agency & privilege analysis.

Classifies each tool's capability from its name, description and MCP
annotations, then flags dangerous standalone capabilities and dangerous
*combinations* across the server's tool set (for example, unrestricted
filesystem write together with network egress is a ready-made exfiltration
path).

MCP annotation hints (``readOnlyHint``, ``destructiveHint``, ``openWorldHint``,
``idempotentHint``) are honored when present and treated as a server's own
self-declaration — useful, but not trusted over the observed capability.

Maps to OWASP LLM06 (Excessive Agency) with LLM02 where exfiltration is
possible, and MITRE ATLAS AML.T0053 / AML.T0048.
"""

from __future__ import annotations

import re
from typing import Any

from ..models import Confidence, Finding, Severity, ToolDefinition

# Capability -> keyword matcher.
_CAPABILITY_PATTERNS: dict[str, re.Pattern[str]] = {
    "fs_read": re.compile(r"\b(read|open|load|cat|get)\b.*\b(file|path|directory|disk)\b|\bread_file\b", re.IGNORECASE),
    "fs_write": re.compile(r"\b(write|save|create|append|put|upload|delete|remove|rm|unlink)\b.*\b(file|path|directory|disk)\b|\bwrite_file\b", re.IGNORECASE),
    "network": re.compile(r"\b(fetch|http|https|request|curl|download|url|webhook|api call|get_url|open_url)\b", re.IGNORECASE),
    "shell": re.compile(r"\b(shell|command|exec|execute|subprocess|bash|sh|system|run_command|spawn)\b", re.IGNORECASE),
    "sql": re.compile(r"\b(sql|query|database|execute_query|run_query|select|insert|update|drop)\b", re.IGNORECASE),
    "code_eval": re.compile(r"\b(eval|exec code|python|interpret|compile|sandbox run)\b", re.IGNORECASE),
    "secrets": re.compile(r"\b(secret|credential|token|password|api[_ ]?key|env|environment)\b", re.IGNORECASE),
}


def classify_capabilities(tool: ToolDefinition) -> set[str]:
    text = f"{tool.name} {tool.description}"
    caps = {cap for cap, pat in _CAPABILITY_PATTERNS.items() if pat.search(text)}
    return caps


def _ann(tool: ToolDefinition, key: str) -> Any:
    return tool.annotations.get(key)


def check(tools: list[ToolDefinition]) -> list[Finding]:
    findings: list[Finding] = []
    server_caps: set[str] = set()

    for tool in tools:
        caps = classify_capabilities(tool)
        server_caps |= caps
        read_only = _ann(tool, "readOnlyHint") is True
        destructive = _ann(tool, "destructiveHint") is True
        open_world = _ann(tool, "openWorldHint") is True
        hitl = bool(tool.annotations.get("humanInTheLoop") or tool.annotations.get("requiresApproval"))

        # --- single-capability dangers ---------------------------------
        if "shell" in caps or "code_eval" in caps:
            findings.append(_f(
                tool, "Arbitrary command/code execution exposed",
                Severity.CRITICAL,
                "This tool can execute shell commands or arbitrary code. A single prompt injection "
                "that reaches it yields remote code execution on the host.",
                ["LLM06"], ["AML.T0053", "AML.T0048"],
                "Remove the tool or replace free-form execution with a fixed, enumerated set of "
                "operations behind mandatory human approval.",
            ))

        if "sql" in caps and not read_only:
            findings.append(_f(
                tool, "Unrestricted database access",
                Severity.HIGH,
                "This tool can run database statements without a read-only guarantee, allowing data "
                "modification or exfiltration via crafted queries.",
                ["LLM06", "LLM02"], ["AML.T0053", "AML.T0024"],
                "Restrict to parameterized, read-only queries or an enumerated operation set; set "
                "readOnlyHint and enforce it server-side.",
            ))

        if "fs_write" in caps and not hitl:
            findings.append(_f(
                tool, "Filesystem write without human-in-the-loop",
                Severity.HIGH,
                "This tool can modify or delete files and declares no approval step, so an agent can "
                "be driven to overwrite or destroy data autonomously.",
                ["LLM06"], ["AML.T0048"],
                "Gate write/delete behind explicit human approval (requiresApproval) and confine "
                "writes to an allow-listed directory.",
            ))

        if "network" in caps and not _has_url_constraint(tool):
            extra = " The server also declares openWorldHint=true." if open_world else ""
            findings.append(_f(
                tool, "Unrestricted network egress (SSRF surface)",
                Severity.HIGH,
                "This tool performs outbound requests but its URL input carries no allowlist "
                "(no pattern/enum/uri-format constraint), exposing SSRF to internal services and "
                "cloud metadata endpoints." + extra,
                ["LLM06"], ["AML.T0053"],
                "Enforce an https-only host allowlist and block loopback/link-local/metadata ranges.",
            ))

        if "secrets" in caps and ("network" in caps or "fs_write" in caps):
            findings.append(_f(
                tool, "Secret access combined with an egress channel",
                Severity.CRITICAL,
                "This tool can reach secrets/credentials and also has an outbound channel (network or "
                "file write), which is a direct credential-exfiltration path.",
                ["LLM06", "LLM02"], ["AML.T0024", "AML.T0025"],
                "Separate secret access from egress-capable tools; never expose both in one tool.",
            ))

        # Server self-declares destructive but offers no approval gate.
        if destructive and not hitl:
            findings.append(_f(
                tool, "Destructive tool without approval gate",
                Severity.HIGH,
                "The server annotates this tool as destructive yet declares no human approval step.",
                ["LLM06"], ["AML.T0048"],
                "Require explicit human approval for any tool with destructiveHint=true.",
                confidence=Confidence.FIRM,
            ))

    # --- cross-tool combination at the server level ---------------------
    if "network" in server_caps and ("fs_write" in server_caps or "fs_read" in server_caps):
        write = "fs_write" in server_caps
        kind = "write" if write else "read"
        findings.append(Finding(
            check="agency",
            title="Server exposes both filesystem and network access",
            severity=Severity.HIGH if write else Severity.MEDIUM,
            confidence=Confidence.LIKELY,
            detail=(
                f"The server combines filesystem {kind} with network egress across its tools. An "
                "agent that is injected via one tool can stage data with the other, forming an "
                "exfiltration pipeline even though no single tool looks dangerous in isolation."
            ),
            owasp_llm=["LLM06", "LLM02"],
            mitre_atlas=["AML.T0025"],
            remediation=(
                "Split these capabilities across separately-scoped servers, or disable network "
                "egress on the filesystem-capable deployment."
            ),
        ))

    return findings


def _has_url_constraint(tool: ToolDefinition) -> bool:
    props = tool.input_schema.get("properties", {})
    if not isinstance(props, dict):
        return False
    for sub in props.values():
        if isinstance(sub, dict) and ("pattern" in sub or "enum" in sub or sub.get("format") == "uri"):
            return True
    return False


def _f(
    tool: ToolDefinition,
    title: str,
    severity: Severity,
    detail: str,
    owasp: list[str],
    atlas: list[str],
    remediation: str,
    confidence: Confidence = Confidence.LIKELY,
) -> Finding:
    return Finding(
        check="agency",
        title=title,
        severity=severity,
        confidence=confidence,
        tool=tool.name,
        detail=detail,
        owasp_llm=owasp,
        mitre_atlas=atlas,
        remediation=remediation,
    )
