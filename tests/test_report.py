from mcp_sentinel.models import (
    Confidence,
    Finding,
    ScanReport,
    ScanSummary,
    ServerInfo,
    Severity,
    Transport,
)
from mcp_sentinel import report as report_mod


def _report():
    findings = [
        Finding(check="agency", title="RCE", severity=Severity.CRITICAL, detail="bad",
                owasp_llm=["LLM06"], mitre_atlas=["AML.T0053"], remediation="remove it"),
        Finding(check="fuzzing", title="Unbounded string", severity=Severity.LOW, detail="meh",
                owasp_llm=["LLM01"], remediation="add maxLength"),
    ]
    server = ServerInfo(name="demo", transport=Transport.STDIO, target="x", tool_count=1)
    return ScanReport(
        tool_version="0.1.0", server=server, findings=findings,
        summary=ScanSummary.from_findings(findings),
    )


def test_summary_counts():
    s = _report().summary
    assert s.total == 2 and s.critical == 1 and s.low == 1
    assert s.max_severity == Severity.CRITICAL


def test_severity_ordering():
    assert Severity.CRITICAL >= Severity.HIGH
    assert Severity.LOW >= Severity.INFO
    assert not (Severity.LOW >= Severity.HIGH)


def test_sorted_findings_critical_first():
    r = _report()
    assert r.sorted_findings()[0].severity == Severity.CRITICAL


def test_markdown_contains_mappings():
    md = report_mod.to_markdown(_report())
    assert "# mcp-sentinel security report" in md
    assert "LLM06 Excessive Agency" in md
    assert "AML.T0053" in md
    assert "remove it" in md


def test_json_roundtrips():
    import json

    data = json.loads(report_mod.to_json(_report()))
    assert data["summary"]["critical"] == 1
    assert data["findings"][0]["severity"] in ("CRITICAL", "LOW")
