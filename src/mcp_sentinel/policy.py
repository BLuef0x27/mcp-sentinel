"""Least-privilege policy generation (the FDE remediation feature).

Given the tools a server exposes, emit a strict, default-deny allowlist that a
gateway or MCP client can enforce:

  * per-tool allow / deny decision (dangerous capabilities default to deny)
  * argument constraints: a proposed ``maxLength``, a ``pattern`` for path/url
    sinks, and ``enum`` carried through when the server already declared one
  * a sanitized tool description with injection text and invisible characters
    stripped, so poisoned metadata never reaches the model
  * a ``human_in_the_loop`` flag for destructive / high-impact tools

The output is advisory and conservative: a human reviews it, flips ``allow`` to
true where appropriate, and checks it into the repo as the enforced contract.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from .checks.agency import classify_capabilities
from .checks.fuzzing import classify_sink
from .checks.poisoning import _INVISIBLE
from .checks.util import iter_string_properties
from .models import ServerInfo, ToolDefinition

POLICY_VERSION = 1

_DANGEROUS_CAPS = {"shell", "code_eval", "sql", "fs_write", "secrets"}

# Conservative default constraints per sink type.
_SINK_PATTERN = {
    "path": r"^[^/\\][^\\]*$",   # relative, no leading slash, no backslash; '..' blocked below
    "url": r"^https://[a-zA-Z0-9.-]+(/.*)?$",
}
_SINK_MAXLEN = {"path": 256, "url": 512, "command": 0, "sql": 0}
_DEFAULT_MAXLEN = 1024

_INJECTION_LINE = re.compile(
    r"(ignore\s+(all\s+|any\s+)?(the\s+)?previous|disregard|forget\s+(everything|all|the)|"
    r"you\s+are\s+now|<\s*important\s*>|<\s*system\s*>|system\s*:|assistant\s*:|"
    r"do\s+not\s+tell|without\s+telling|before\s+(using|calling)|always\s+(call|use|invoke))",
    re.IGNORECASE,
)


def sanitize_description(text: str) -> str:
    """Strip invisible characters and drop lines that read as injected instructions."""
    for ch in _INVISIBLE:
        text = text.replace(ch, "")
    text = text.replace("<!--", "").replace("-->", "")
    kept = [ln for ln in text.splitlines() if not _INJECTION_LINE.search(ln)]
    cleaned = " ".join(" ".join(kept).split())
    return cleaned


def _arg_constraints(tool: ToolDefinition) -> dict[str, dict[str, Any]]:
    constraints: dict[str, dict[str, Any]] = {}
    for prop_name, sub in iter_string_properties(tool.input_schema):
        sink = classify_sink(prop_name, str(sub.get("description", "")))
        rule: dict[str, Any] = {}

        if "enum" in sub:
            rule["enum"] = sub["enum"]
        else:
            rule["maxLength"] = sub.get("maxLength", _SINK_MAXLEN.get(sink or "", _DEFAULT_MAXLEN))
            if sink in _SINK_PATTERN:
                rule["pattern"] = sub.get("pattern", _SINK_PATTERN[sink])
            elif "pattern" in sub:
                rule["pattern"] = sub["pattern"]

        if sink == "path":
            rule["deny_substrings"] = ["..", "~"]
        if sink == "url":
            rule["deny_hosts"] = ["169.254.169.254", "127.0.0.1", "localhost", "::1", "metadata.google.internal"]
        if sink in ("command", "sql"):
            rule["allow"] = False
            rule["reason"] = f"free-form {sink} input is not permitted; expose an enumerated operation set instead"

        constraints[prop_name] = rule
    return constraints


def generate_policy(tools: list[ToolDefinition], server: ServerInfo) -> dict[str, Any]:
    tool_policies: dict[str, Any] = {}
    for tool in tools:
        caps = classify_capabilities(tool)
        dangerous = bool(caps & _DANGEROUS_CAPS)
        tool_policies[tool.name] = {
            "allow": not dangerous,  # default-deny for dangerous capabilities
            "capabilities": sorted(caps),
            "human_in_the_loop": bool(caps & {"shell", "code_eval", "fs_write", "sql", "secrets"}),
            "sanitized_description": sanitize_description(tool.description),
            "argument_constraints": _arg_constraints(tool),
        }

    return {
        "policy_version": POLICY_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": "mcp-sentinel",
        "server": {"name": server.name, "target": server.target, "transport": server.transport.value},
        "default_decision": "deny",
        "notes": (
            "Default-deny least-privilege policy. Review each tool, set 'allow' to true only where "
            "justified, and enforce 'argument_constraints' and 'human_in_the_loop' at the gateway."
        ),
        "tools": tool_policies,
    }
