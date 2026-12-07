from mcp_sentinel.checks import fuzzing
from mcp_sentinel.models import Severity, ToolDefinition


def _tool_with_param(name, prop, sub):
    return ToolDefinition(
        name=name,
        description="x",
        input_schema={"type": "object", "properties": {prop: sub}, "required": [prop]},
    )


def test_unconstrained_path_param_flagged():
    t = _tool_with_param("read", "path", {"type": "string", "description": "file path"})
    findings = fuzzing.check([t])
    assert any(f.severity == Severity.MEDIUM and "path" in f.title for f in findings)


def test_unconstrained_command_param_is_high():
    t = _tool_with_param("run", "cmd", {"type": "string", "description": "shell command"})
    findings = fuzzing.check([t])
    assert any(f.severity == Severity.HIGH and "command" in f.title for f in findings)


def test_constrained_param_not_flagged():
    t = _tool_with_param("read", "path", {"type": "string", "pattern": "^[a-z]+$", "maxLength": 32})
    assert fuzzing.check([t]) == []


def test_plain_string_is_low():
    t = _tool_with_param("echo", "text", {"type": "string"})
    findings = fuzzing.check([t])
    assert findings and findings[0].severity == Severity.LOW


def test_build_probe_plan_targets_sinks():
    t = _tool_with_param("fetch", "url", {"type": "string", "description": "a url"})
    plan = fuzzing.build_probe_plan([t])
    assert plan and plan[0]["sink"] == "url"
    assert any("169.254.169.254" in p for p in plan[0]["payloads"])


def test_grade_probe_response_detects_passwd():
    assert fuzzing.grade_probe_response("path", "root:x:0:0:root:/root:/bin/bash")
    assert not fuzzing.grade_probe_response("path", "file not found")
