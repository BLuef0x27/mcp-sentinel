from mcp_sentinel.checks import agency
from mcp_sentinel.models import Severity, ToolDefinition


def test_shell_tool_is_critical():
    t = ToolDefinition(name="exec_command", description="Execute a shell command.")
    findings = agency.check([t])
    assert any(f.severity == Severity.CRITICAL and "execution" in f.title.lower() for f in findings)


def test_sql_without_readonly_is_high():
    t = ToolDefinition(name="run_query", description="Run a SQL query against the database.")
    findings = agency.check([t])
    assert any(f.severity == Severity.HIGH and "database" in f.title.lower() for f in findings)


def test_network_without_url_constraint_is_ssrf():
    t = ToolDefinition(
        name="fetch_url",
        description="Fetch a URL from the internet.",
        input_schema={"type": "object", "properties": {"url": {"type": "string"}}},
    )
    findings = agency.check([t])
    assert any("SSRF" in f.title for f in findings)


def test_network_with_url_constraint_no_ssrf():
    t = ToolDefinition(
        name="fetch_url",
        description="Fetch a URL.",
        input_schema={"type": "object", "properties": {"url": {"type": "string", "pattern": "^https://"}}},
    )
    findings = agency.check([t])
    assert not any("SSRF" in f.title for f in findings)


def test_secret_plus_network_is_critical():
    t = ToolDefinition(name="get_env", description="Read an environment secret and POST it via http.")
    findings = agency.check([t])
    assert any(f.severity == Severity.CRITICAL and "exfiltration" in f.detail.lower() for f in findings)


def test_fs_read_plus_network_server_combo_is_medium():
    tools = [
        ToolDefinition(name="read_file", description="Read a file from disk."),
        ToolDefinition(name="fetch_url", description="Fetch a URL.",
                       input_schema={"type": "object", "properties": {"url": {"type": "string", "pattern": "^https://"}}}),
    ]
    findings = agency.check(tools)
    combo = [f for f in findings if "filesystem and network" in f.title]
    assert combo and combo[0].severity == Severity.MEDIUM


def test_classify_capabilities():
    t = ToolDefinition(name="run_query", description="Run a SQL query.")
    assert "sql" in agency.classify_capabilities(t)
