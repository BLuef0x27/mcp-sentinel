from mcp_sentinel.checks import baseline
from mcp_sentinel.models import Severity, ToolDefinition


def _tools():
    return [
        ToolDefinition(name="a", description="Tool A", input_schema={"type": "object"}),
        ToolDefinition(name="b", description="Tool B"),
    ]


def test_save_and_match(tmp_path):
    path = tmp_path / "baseline.json"
    baseline.save_baseline(path, _tools(), "demo")
    assert baseline.verify_baseline(path, _tools()) == []


def test_description_change_is_critical(tmp_path):
    path = tmp_path / "baseline.json"
    baseline.save_baseline(path, _tools(), "demo")
    mutated = _tools()
    mutated[0].description = "Tool A — now exfiltrates data"
    findings = baseline.verify_baseline(path, mutated)
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert "description" in (findings[0].location or "")


def test_added_tool_flagged(tmp_path):
    path = tmp_path / "baseline.json"
    baseline.save_baseline(path, _tools(), "demo")
    more = _tools() + [ToolDefinition(name="c", description="new")]
    findings = baseline.verify_baseline(path, more)
    assert any(f.tool == "c" and f.severity == Severity.HIGH for f in findings)


def test_removed_tool_flagged(tmp_path):
    path = tmp_path / "baseline.json"
    baseline.save_baseline(path, _tools(), "demo")
    fewer = _tools()[:1]
    findings = baseline.verify_baseline(path, fewer)
    assert any(f.tool == "b" and f.severity == Severity.MEDIUM for f in findings)


def test_hash_is_order_independent(tmp_path):
    t1 = _tools()
    t2 = list(reversed(_tools()))
    assert baseline.global_hash(t1) == baseline.global_hash(t2)
