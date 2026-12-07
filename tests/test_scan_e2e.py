"""End-to-end: spawn the vulnerable stdio server and scan it for real.

Requires the ``mcp`` SDK. Skipped automatically where it is not installed so the
pure-logic unit tests still run everywhere.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("mcp")
anyio = pytest.importorskip("anyio")

from mcp_sentinel.connect import active_probe, collect  # noqa: E402
from mcp_sentinel.models import Severity, Transport  # noqa: E402
from mcp_sentinel.scanner import run_scan  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
VULN = REPO / "examples" / "vulnerable_mcp_server.py"
HARDENED = REPO / "examples" / "hardened_mcp_server.py"


def _scan(server_path: Path):
    cmd = f"{sys.executable} {server_path}"

    async def _run():
        return await collect(Transport.STDIO, cmd, command=cmd)

    server, tools = anyio.run(_run)
    return run_scan(tools, server), tools


def test_vulnerable_server_has_criticals():
    report, tools = _scan(VULN)
    assert report.server.tool_count >= 4
    assert report.summary.critical >= 1
    titles = [f.title for f in report.findings]
    assert any("execution" in t.lower() for t in titles)        # shell RCE
    assert any("injection" in t.lower() for t in titles)        # poisoned get_weather
    assert any("shadowing" in t.lower() for t in titles)        # cross-tool


def test_hardened_server_has_no_criticals():
    report, _ = _scan(HARDENED)
    assert report.summary.critical == 0
    assert report.summary.high == 0


def test_active_probe_confirms_path_traversal():
    _, tools = _scan(VULN)
    # Probe only the read_file path sink (non-destructive, read-only canary).
    plan = [{
        "tool": "read_file",
        "parameter": "path",
        "sink": "path",
        "payloads": ["/etc/passwd"],
    }]
    cmd = f"{sys.executable} {VULN}"

    async def _run():
        return await active_probe(Transport.STDIO, plan, command=cmd)

    findings = anyio.run(_run)
    # On a POSIX CI runner /etc/passwd exists; assert the canary was confirmed.
    if sys.platform != "win32":
        assert any(f.severity == Severity.CRITICAL and "canary" in f.title.lower() for f in findings)
