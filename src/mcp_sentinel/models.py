"""Strict data models for mcp-sentinel.

Everything that crosses a module boundary is a pydantic model so that a
malformed MCP server (or a malicious one) cannot smuggle unexpected shapes
into the scanner. The scanner core operates purely on :class:`ToolDefinition`
objects, which decouples detection logic from the live transport and makes
every check unit-testable without a running server.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Severity(str, Enum):
    """Finding severity, ordered so it can be compared numerically."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        return order[self]

    def __ge__(self, other: object) -> bool:  # type: ignore[override]
        if isinstance(other, Severity):
            return self.rank >= other.rank
        return NotImplemented


class Transport(str, Enum):
    STDIO = "stdio"
    SSE = "sse"
    HTTP = "http"


class Confidence(str, Enum):
    FIRM = "firm"          # deterministic match (hash drift, missing constraint)
    LIKELY = "likely"      # strong heuristic (known injection phrase)
    TENTATIVE = "tentative"  # weak heuristic, worth a human look


class ToolDefinition(BaseModel):
    """A normalized MCP tool, independent of transport or SDK version."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    annotations: dict[str, Any] = Field(default_factory=dict)

    def canonical(self) -> dict[str, Any]:
        """Deterministic representation used for baseline hashing."""
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
            "annotations": self.annotations,
        }


class ServerInfo(BaseModel):
    name: str = "unknown"
    version: str = "unknown"
    transport: Transport
    target: str  # the command line or URL used to reach it
    tool_count: int = 0
    resource_count: int = 0
    prompt_count: int = 0


class Finding(BaseModel):
    """One security observation, mapped to industry frameworks."""

    check: str                      # which module produced it, e.g. "poisoning"
    title: str
    severity: Severity
    confidence: Confidence = Confidence.LIKELY
    tool: str | None = None         # tool name, if scoped to one tool
    location: str | None = None     # e.g. "description" or "input_schema.properties.path.description"
    detail: str
    evidence: str | None = None     # the offending snippet (truncated/escaped)
    owasp_llm: list[str] = Field(default_factory=list)   # e.g. ["LLM01", "LLM07"]
    mitre_atlas: list[str] = Field(default_factory=list)  # e.g. ["AML.T0051.000"]
    remediation: str = ""


class ScanSummary(BaseModel):
    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    @classmethod
    def from_findings(cls, findings: list[Finding]) -> "ScanSummary":
        s = cls(total=len(findings))
        for f in findings:
            setattr(s, f.severity.value.lower(), getattr(s, f.severity.value.lower()) + 1)
        return s

    @property
    def max_severity(self) -> Severity:
        for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
            if getattr(self, sev.value.lower()) > 0:
                return sev
        return Severity.INFO


class BaselineStatus(str, Enum):
    NOT_CHECKED = "not_checked"
    SAVED = "saved"
    MATCH = "match"
    DRIFT = "drift"


class ScanReport(BaseModel):
    tool_version: str
    generated_at: datetime = Field(default_factory=_utcnow)
    server: ServerInfo
    tools: list[ToolDefinition] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    summary: ScanSummary = Field(default_factory=ScanSummary)
    baseline_status: BaselineStatus = BaselineStatus.NOT_CHECKED

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-f.severity.rank, f.check, f.tool or ""))
