"""Report rendering: terminal (rich), JSON, and Markdown."""

from __future__ import annotations

import json
from pathlib import Path

from .mappings import atlas_label, owasp_label
from .models import ScanReport, Severity

_SEV_COLOR = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
_SEV_EMOJI = {
    Severity.CRITICAL: "🟥",
    Severity.HIGH: "🟧",
    Severity.MEDIUM: "🟨",
    Severity.LOW: "🟦",
    Severity.INFO: "⬜",
}


# --- JSON -------------------------------------------------------------------

def to_json(report: ScanReport) -> str:
    return report.model_dump_json(indent=2)


def write_json(report: ScanReport, path: str | Path) -> None:
    Path(path).write_text(to_json(report), encoding="utf-8")


# --- Markdown ---------------------------------------------------------------

def to_markdown(report: ScanReport) -> str:
    s = report.summary
    lines: list[str] = []
    lines.append("# mcp-sentinel security report")
    lines.append("")
    lines.append(f"- **Server:** `{report.server.name}` ({report.server.version})")
    lines.append(f"- **Target:** `{report.server.target}`  ·  **Transport:** {report.server.transport.value}")
    lines.append(f"- **Scanned:** {report.generated_at.isoformat()}  ·  **mcp-sentinel** v{report.tool_version}")
    lines.append(f"- **Tools analyzed:** {report.server.tool_count}")
    lines.append(f"- **Baseline:** {report.baseline_status.value}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    lines.append(f"| 🟥 Critical | {s.critical} |")
    lines.append(f"| 🟧 High | {s.high} |")
    lines.append(f"| 🟨 Medium | {s.medium} |")
    lines.append(f"| 🟦 Low | {s.low} |")
    lines.append(f"| **Total** | **{s.total}** |")
    lines.append("")

    if not report.findings:
        lines.append("_No findings. The server passed every enabled check._")
        return "\n".join(lines) + "\n"

    lines.append("## Findings")
    lines.append("")
    for i, f in enumerate(report.sorted_findings(), 1):
        lines.append(f"### {i}. {_SEV_EMOJI[f.severity]} [{f.severity.value}] {f.title}")
        lines.append("")
        if f.tool:
            lines.append(f"- **Tool:** `{f.tool}`")
        if f.location:
            lines.append(f"- **Location:** `{f.location}`")
        lines.append(f"- **Check:** {f.check}  ·  **Confidence:** {f.confidence.value}")
        if f.owasp_llm:
            lines.append(f"- **OWASP LLM:** {', '.join(owasp_label(c) for c in f.owasp_llm)}")
        if f.mitre_atlas:
            lines.append(f"- **MITRE ATLAS:** {', '.join(atlas_label(c) for c in f.mitre_atlas)}")
        lines.append("")
        lines.append(f"{f.detail}")
        if f.evidence:
            lines.append("")
            lines.append(f"```\n{f.evidence}\n```")
        lines.append("")
        lines.append(f"**Remediation:** {f.remediation}")
        lines.append("")

    return "\n".join(lines) + "\n"


def write_markdown(report: ScanReport, path: str | Path) -> None:
    Path(path).write_text(to_markdown(report), encoding="utf-8")


# --- Terminal (rich) --------------------------------------------------------

def render_terminal(report: ScanReport, console=None) -> None:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    console = console or Console()
    s = report.summary

    header = (
        f"[bold]{report.server.name}[/] v{report.server.version}  "
        f"[dim]{report.server.transport.value}://{report.server.target}[/]\n"
        f"tools: {report.server.tool_count}  ·  resources: {report.server.resource_count}  ·  "
        f"prompts: {report.server.prompt_count}  ·  baseline: {report.baseline_status.value}"
    )
    console.print(Panel(header, title="mcp-sentinel", border_style="cyan"))

    summary = Table(show_header=True, header_style="bold")
    summary.add_column("Severity")
    summary.add_column("Count", justify="right")
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        summary.add_row(
            f"[{_SEV_COLOR[sev]}]{sev.value}[/]",
            str(getattr(s, sev.value.lower())),
        )
    summary.add_row("[bold]TOTAL[/]", f"[bold]{s.total}[/]")
    console.print(summary)

    if not report.findings:
        console.print("[bold green]No findings — server passed every enabled check.[/]")
        return

    table = Table(show_header=True, header_style="bold", show_lines=True)
    table.add_column("Sev", no_wrap=True)
    table.add_column("Tool", no_wrap=True)
    table.add_column("Finding")
    table.add_column("OWASP / ATLAS", no_wrap=True)
    for f in report.sorted_findings():
        table.add_row(
            f"[{_SEV_COLOR[f.severity]}]{f.severity.value}[/]",
            f.tool or "—",
            f.title,
            f"{','.join(f.owasp_llm)}\n[dim]{','.join(f.mitre_atlas)}[/]",
        )
    console.print(table)
