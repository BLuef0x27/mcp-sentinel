"""Rug-pull / schema-drift detection via cryptographic baselines.

A server can present benign tool definitions during review and swap in malicious
ones later (a "rug pull"). We defend by recording a SHA-256 baseline of every
tool definition and flagging any later deviation.

  * ``save_baseline(path, ...)``   -- write the signed snapshot
  * ``verify_baseline(path, ...)`` -- compare current tools to the snapshot

Hashing is over a canonical JSON encoding (sorted keys, no insignificant
whitespace) so that key ordering alone never produces a false drift.

Maps to OWASP LLM04 (Data and Model Poisoning) / LLM01 and MITRE ATLAS
AML.T0053 (LLM Plugin Compromise).
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..models import Confidence, Finding, Severity, ToolDefinition

BASELINE_VERSION = 1


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def tool_hash(tool: ToolDefinition) -> str:
    return hashlib.sha256(_canonical_bytes(tool.canonical())).hexdigest()


def global_hash(tools: list[ToolDefinition]) -> str:
    ordered = sorted((t.canonical() for t in tools), key=lambda d: d["name"])
    return hashlib.sha256(_canonical_bytes(ordered)).hexdigest()


def build_baseline(tools: list[ToolDefinition], target: str) -> dict[str, Any]:
    return {
        "baseline_version": BASELINE_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "global_sha256": global_hash(tools),
        "tools": {
            t.name: {"sha256": tool_hash(t), "definition": t.canonical()}
            for t in tools
        },
    }


def save_baseline(path: str | Path, tools: list[ToolDefinition], target: str) -> dict[str, Any]:
    data = build_baseline(tools, target)
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")
    return data


def load_baseline(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def verify_baseline(path: str | Path, tools: list[ToolDefinition]) -> list[Finding]:
    """Compare the live tool set against a saved baseline and report every change."""
    baseline = load_baseline(path)
    findings: list[Finding] = []

    if global_hash(tools) == baseline.get("global_sha256"):
        return findings  # exact match, nothing changed

    base_tools: dict[str, dict[str, Any]] = baseline.get("tools", {})
    current = {t.name: t for t in tools}

    added = sorted(set(current) - set(base_tools))
    removed = sorted(set(base_tools) - set(current))
    common = sorted(set(current) & set(base_tools))

    for name in added:
        findings.append(Finding(
            check="baseline",
            title=f"New tool appeared since baseline: '{name}'",
            severity=Severity.HIGH,
            confidence=Confidence.FIRM,
            tool=name,
            detail="A tool not present in the signed baseline is now exposed by the server.",
            owasp_llm=["LLM04", "LLM01"],
            mitre_atlas=["AML.T0053"],
            remediation="Review and re-approve the new tool, then re-run --save-baseline.",
        ))

    for name in removed:
        findings.append(Finding(
            check="baseline",
            title=f"Tool removed since baseline: '{name}'",
            severity=Severity.MEDIUM,
            confidence=Confidence.FIRM,
            tool=name,
            detail="A tool present in the signed baseline is no longer exposed; clients may break.",
            owasp_llm=["LLM04"],
            mitre_atlas=["AML.T0053"],
            remediation="Confirm the removal was intended, then re-run --save-baseline.",
        ))

    for name in common:
        if tool_hash(current[name]) == base_tools[name].get("sha256"):
            continue
        old = base_tools[name].get("definition", {})
        new = current[name].canonical()
        changed = _diff_fields(old, new)
        # A silently rewritten description is the classic rug-pull vector.
        desc_changed = "description" in changed or any(c.startswith("input_schema") for c in changed)
        findings.append(Finding(
            check="baseline",
            title=f"Tool definition changed since baseline: '{name}'",
            severity=Severity.CRITICAL if desc_changed else Severity.HIGH,
            confidence=Confidence.FIRM,
            tool=name,
            location=", ".join(changed) or None,
            detail=(
                f"The definition of '{name}' no longer matches the signed baseline "
                f"(changed: {', '.join(changed) or 'unknown'}). This is the signature of a "
                "rug-pull attack, where a trusted tool is swapped for a hostile one post-approval."
            ),
            owasp_llm=["LLM04", "LLM01"],
            mitre_atlas=["AML.T0053", "AML.T0051"],
            remediation=(
                "Halt use of this server until the change is reviewed. If the change is legitimate, "
                "re-run --save-baseline to re-sign the definition."
            ),
        ))

    return findings


def _diff_fields(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    changed: list[str] = []
    for key in ("name", "description", "input_schema", "annotations"):
        if old.get(key) != new.get(key):
            changed.append(key)
    return changed
