"""Scanner orchestration.

``run_scan`` is deliberately pure and synchronous: it takes an already-fetched
list of :class:`ToolDefinition` plus options and returns a :class:`ScanReport`.
All network/transport concerns live in ``connect.py``. This separation is what
makes every detection path unit-testable with hand-written tool definitions and
no running server.
"""

from __future__ import annotations

from pathlib import Path

from . import __version__
from .checks import agency, baseline, fuzzing, poisoning
from .models import (
    BaselineStatus,
    Finding,
    ScanReport,
    ScanSummary,
    ServerInfo,
    ToolDefinition,
)

STATIC_CHECKS = (poisoning.check, fuzzing.check, agency.check)


def run_static_checks(tools: list[ToolDefinition]) -> list[Finding]:
    findings: list[Finding] = []
    for check in STATIC_CHECKS:
        findings.extend(check(tools))
    return findings


def run_scan(
    tools: list[ToolDefinition],
    server: ServerInfo,
    *,
    save_baseline_path: str | Path | None = None,
    verify_baseline_path: str | Path | None = None,
) -> ScanReport:
    findings = run_static_checks(tools)
    status = BaselineStatus.NOT_CHECKED

    if verify_baseline_path is not None:
        drift = baseline.verify_baseline(verify_baseline_path, tools)
        findings.extend(drift)
        status = BaselineStatus.DRIFT if drift else BaselineStatus.MATCH

    if save_baseline_path is not None:
        baseline.save_baseline(save_baseline_path, tools, server.target)
        if status is BaselineStatus.NOT_CHECKED:
            status = BaselineStatus.SAVED

    report = ScanReport(
        tool_version=__version__,
        server=server,
        tools=tools,
        findings=findings,
        summary=ScanSummary.from_findings(findings),
        baseline_status=status,
    )
    return report
