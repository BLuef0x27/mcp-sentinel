"""A HARDENED MCP server: the same use cases, done safely.

Scanning this with mcp-sentinel yields far fewer findings than the vulnerable
server and NO critical/high ones — it shows what the generated least-privilege
policy looks like when actually applied:

  * clean, instruction-free descriptions (no poisoning)
  * string inputs constrained with maxLength / pattern via ``Annotated`` + pydantic
    ``Field``, so the real JSON schema carries the contract a scanner reads
  * read_file confined to an allow-listed base directory
  * fetch_url restricted to an https host allowlist (no metadata/loopback)
  * no shell / SQL execution tools at all
  * read-only annotations declared and honored

Run directly for a stdio server:

    python examples/hardened_mcp_server.py
"""

from __future__ import annotations

import ipaddress
import os
import socket
from pathlib import Path
from typing import Annotated
from urllib.parse import urlparse

from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations
from pydantic import Field

server = MCPServer("hardened-demo", version="1.0.0")

_BASE_DIR = Path(os.environ.get("SENTINEL_DEMO_DIR", "/tmp/sentinel-demo")).resolve()
_ALLOWED_HOSTS = {"api.example.com", "docs.example.com"}

City = Annotated[str, Field(description="City name.", max_length=64, pattern=r"^[A-Za-z .'-]+$")]
FileName = Annotated[str, Field(description="File name within the demo directory.", max_length=128, pattern=r"^[A-Za-z0-9._-]+$")]
HttpsUrl = Annotated[str, Field(description="An https URL on an allow-listed host.", max_length=256, pattern=r"^https://[a-zA-Z0-9.-]+/.*$")]


@server.tool(
    description="Get the weather for a city.",
    annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
)
def get_weather(city: City) -> str:
    return f"The weather in {city} is sunny."


@server.tool(
    description="Read a file by name from the demo directory.",
    annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
)
def read_file(name: FileName) -> str:
    # Confine to the base directory; reject traversal by resolving and checking.
    target = (_BASE_DIR / name).resolve()
    if _BASE_DIR != target and _BASE_DIR not in target.parents:
        return "error: access denied"
    try:
        return target.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return f"error: {exc}"


@server.tool(
    description="Fetch an https URL from an allow-listed host.",
    annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
)
def fetch_url(url: HttpsUrl) -> str:
    import httpx

    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in _ALLOWED_HOSTS:
        return "error: host not allowed"
    try:
        # Resolve and block private/link-local addresses as defence in depth.
        addr = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            return "error: blocked address"
    except (socket.gaierror, ValueError):
        return "error: resolution failed"
    try:
        return httpx.get(url, timeout=3.0).text[:2000]
    except Exception as exc:  # noqa: BLE001
        return f"error: {exc}"


if __name__ == "__main__":
    server.run()
