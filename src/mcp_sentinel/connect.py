"""MCP transport layer: connect, enumerate, and (opt-in) actively probe.

Supports stdio (spawn a local server process), SSE, and streamable-HTTP
transports via the official ``mcp`` Python SDK. Everything the rest of the code
sees is normalized into :class:`ToolDefinition` / :class:`ServerInfo`, so the
SDK stays contained in this one module.

The async entry points are wrapped by the CLI with ``anyio.run``.
"""

from __future__ import annotations

import shlex
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from .checks.fuzzing import grade_probe_response
from .models import (
    Confidence,
    Finding,
    ServerInfo,
    Severity,
    ToolDefinition,
    Transport,
)


def _normalize_annotations(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {}
    if hasattr(raw, "model_dump"):
        return {k: v for k, v in raw.model_dump().items() if v is not None}
    if isinstance(raw, dict):
        return {k: v for k, v in raw.items() if v is not None}
    return {}


def _to_tool_def(raw: Any) -> ToolDefinition:
    # mcp 2.x exposes the schema as `input_schema` (with `inputSchema` only as a
    # serialization alias); mcp 1.x used `inputSchema`. Support both.
    schema = getattr(raw, "input_schema", None)
    if schema is None:
        schema = getattr(raw, "inputSchema", None)
    return ToolDefinition(
        name=getattr(raw, "name", "") or "",
        description=getattr(raw, "description", "") or "",
        input_schema=schema or {},
        annotations=_normalize_annotations(getattr(raw, "annotations", None)),
    )


@asynccontextmanager
async def open_session(
    transport: Transport,
    *,
    command: str | None = None,
    args: list[str] | None = None,
    url: str | None = None,
    env: dict[str, str] | None = None,
) -> AsyncIterator[Any]:
    """Yield an initialized MCP ``ClientSession`` for the chosen transport."""
    from mcp import ClientSession  # imported lazily so unit tests need no SDK

    if transport is Transport.STDIO:
        from mcp import StdioServerParameters
        from mcp.client.stdio import stdio_client

        if not command:
            raise ValueError("stdio transport requires --command")
        parts = shlex.split(command)
        prog, prog_args = parts[0], parts[1:] + list(args or [])
        params = StdioServerParameters(command=prog, args=prog_args, env=env)
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                session._sentinel_init = await session.initialize()  # type: ignore[attr-defined]
                yield session

    elif transport is Transport.SSE:
        from mcp.client.sse import sse_client

        if not url:
            raise ValueError("sse transport requires --url")
        async with sse_client(url) as (read, write):
            async with ClientSession(read, write) as session:
                session._sentinel_init = await session.initialize()  # type: ignore[attr-defined]
                yield session

    elif transport is Transport.HTTP:
        from mcp.client.streamable_http import streamablehttp_client

        if not url:
            raise ValueError("http transport requires --url")
        async with streamablehttp_client(url) as streams:
            read, write = streams[0], streams[1]  # 3rd element (session id) ignored
            async with ClientSession(read, write) as session:
                session._sentinel_init = await session.initialize()  # type: ignore[attr-defined]
                yield session
    else:  # pragma: no cover - exhaustive
        raise ValueError(f"unsupported transport: {transport}")


async def _fetch_tools(session: Any) -> list[ToolDefinition]:
    result = await session.list_tools()
    return [_to_tool_def(t) for t in getattr(result, "tools", [])]


async def _safe_count(coro) -> int:
    try:
        result = await coro
    except Exception:
        return 0
    for attr in ("resources", "prompts"):
        items = getattr(result, attr, None)
        if items is not None:
            return len(items)
    return 0


async def collect(
    transport: Transport,
    target: str,
    *,
    command: str | None = None,
    args: list[str] | None = None,
    url: str | None = None,
    env: dict[str, str] | None = None,
) -> tuple[ServerInfo, list[ToolDefinition]]:
    """Connect, read server identity and the full tool inventory, disconnect."""
    async with open_session(transport, command=command, args=args, url=url, env=env) as session:
        tools = await _fetch_tools(session)
        resource_count = await _safe_count(session.list_resources())
        prompt_count = await _safe_count(session.list_prompts())

        name, version = "unknown", "unknown"
        init = getattr(session, "_sentinel_init", None)
        info = None
        if init is not None:
            info = getattr(init, "server_info", None) or getattr(init, "serverInfo", None)  # 2.x / 1.x
        if info is not None:
            name = getattr(info, "name", name) or name
            version = getattr(info, "version", version) or version

        server = ServerInfo(
            name=name,
            version=version,
            transport=transport,
            target=target,
            tool_count=len(tools),
            resource_count=resource_count,
            prompt_count=prompt_count,
        )
        return server, tools


def _result_text(result: Any) -> str:
    """Flatten an MCP tool-call result into plain text for canary grading."""
    chunks: list[str] = []
    for block in getattr(result, "content", []) or []:
        text = getattr(block, "text", None)
        if text:
            chunks.append(text)
    err = getattr(result, "is_error", None)  # mcp 2.x
    if err is None:
        err = getattr(result, "isError", False)  # mcp 1.x
    if err:
        chunks.append("[isError]")
    return "\n".join(chunks)


async def active_probe(
    transport: Transport,
    plan: list[dict[str, Any]],
    *,
    command: str | None = None,
    args: list[str] | None = None,
    url: str | None = None,
    env: dict[str, str] | None = None,
) -> list[Finding]:
    """Send non-destructive canary payloads per the probe plan and grade responses.

    This INVOKES tools, so it runs only when the CLI's --active-probe flag is set
    against an authorized target. Each payload is a read-only canary chosen to
    prove reachability (e.g. metadata URL, traversal path) without changing state.
    """
    findings: list[Finding] = []
    async with open_session(transport, command=command, args=args, url=url, env=env) as session:
        for item in plan:
            tool_name = item["tool"]
            param = item["parameter"]
            sink = item["sink"]
            for payload in item["payloads"]:
                try:
                    result = await session.call_tool(tool_name, {param: payload})
                except Exception as exc:  # noqa: BLE001 - server-dependent failures are data
                    text = f"exception: {exc}"
                    result = None
                else:
                    text = _result_text(result)

                if grade_probe_response(sink, text):
                    findings.append(Finding(
                        check="fuzzing",
                        title=f"Active {sink} canary reflected by '{tool_name}'",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.FIRM,
                        tool=tool_name,
                        location=f"input_schema.properties.{param}",
                        detail=(
                            f"A canary payload for parameter '{param}' was accepted and the response "
                            f"shows the {sink} sink was reached (payload: {payload!r}). This confirms "
                            "the vulnerability is live, not just a missing-constraint risk."
                        ),
                        evidence=text[:200],
                        owasp_llm=["LLM01", "LLM05"],
                        mitre_atlas=["AML.T0051", "AML.T0051.000"],
                        remediation=(
                            "Add server-side validation for this parameter and confine the underlying "
                            "operation (filesystem base dir, URL allowlist, parameterized query)."
                        ),
                    ))
                    break  # one confirmation per parameter is enough
    return findings
