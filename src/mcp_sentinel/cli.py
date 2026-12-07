"""mcp-sentinel command-line interface."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from . import __version__
from . import policy as policy_mod
from . import report as report_mod
from .models import Severity, Transport
from .scanner import run_scan

app = typer.Typer(
    add_completion=False,
    help="Security scanner and least-privilege policy generator for MCP servers.",
    no_args_is_help=True,
)
console = Console()
err = Console(stderr=True)


def _run_async(coro):
    import anyio

    return anyio.run(lambda: coro)


@app.command()
def version() -> None:
    """Print the mcp-sentinel version."""
    console.print(f"mcp-sentinel {__version__}")


@app.command()
def scan(
    transport: Transport = typer.Option(Transport.STDIO, "--transport", case_sensitive=False, help="MCP transport."),
    command: Optional[str] = typer.Option(None, "--command", help="Command to launch a stdio server, e.g. 'python examples/vulnerable_mcp_server.py'."),
    args: Optional[str] = typer.Option(None, "--args", help="Extra args appended to the stdio command (space-separated)."),
    url: Optional[str] = typer.Option(None, "--url", help="URL for sse/http transports."),
    output_json: Optional[Path] = typer.Option(None, "--output-json", help="Write the full report as JSON."),
    output_md: Optional[Path] = typer.Option(None, "--output-md", help="Write the report as Markdown."),
    generate_policy: Optional[Path] = typer.Option(None, "--generate-policy", help="Write a least-privilege policy JSON."),
    save_baseline: Optional[Path] = typer.Option(None, "--save-baseline", help="Save a SHA-256 baseline of the tool definitions."),
    verify_baseline: Optional[Path] = typer.Option(None, "--verify-baseline", help="Verify tools against a saved baseline (rug-pull detection)."),
    active_probe: bool = typer.Option(False, "--active-probe", help="DANGER: actually invoke tools with non-destructive canaries. Authorized targets only."),
    fail_on: Optional[Severity] = typer.Option(None, "--fail-on", case_sensitive=False, help="Exit non-zero if any finding is at or above this severity, e.g. HIGH (CI gating)."),
    quiet: bool = typer.Option(False, "--quiet", help="Suppress the terminal report (still writes files)."),
) -> None:
    """Scan an MCP server for security and red-team issues."""
    from .connect import active_probe as run_active_probe
    from .connect import collect

    target = command or url or ""
    if transport is Transport.STDIO and not command:
        err.print("[bold red]error:[/] --transport stdio requires --command")
        raise typer.Exit(2)
    if transport in (Transport.SSE, Transport.HTTP) and not url:
        err.print(f"[bold red]error:[/] --transport {transport.value} requires --url")
        raise typer.Exit(2)

    extra_args = args.split() if args else None

    try:
        server, tools = _run_async(
            collect(transport, target, command=command, args=extra_args, url=url)
        )
    except Exception as exc:  # noqa: BLE001 - surface connection failures cleanly
        err.print(f"[bold red]connection failed:[/] {exc}")
        raise typer.Exit(2)

    report = run_scan(
        tools,
        server,
        save_baseline_path=save_baseline,
        verify_baseline_path=verify_baseline,
    )

    if active_probe:
        from .checks.fuzzing import build_probe_plan

        plan = build_probe_plan(tools)
        if plan:
            if not quiet:
                err.print(f"[yellow]active-probe: sending canaries to {len(plan)} parameter(s)…[/]")
            probe_findings = _run_async(
                run_active_probe(transport, plan, command=command, args=extra_args, url=url)
            )
            report.findings.extend(probe_findings)
            from .models import ScanSummary

            report.summary = ScanSummary.from_findings(report.findings)

    if not quiet:
        report_mod.render_terminal(report, console)

    if output_json:
        report_mod.write_json(report, output_json)
        console.print(f"[green]wrote[/] {output_json}")
    if output_md:
        report_mod.write_markdown(report, output_md)
        console.print(f"[green]wrote[/] {output_md}")
    if generate_policy:
        pol = policy_mod.generate_policy(tools, server)
        Path(generate_policy).write_text(json.dumps(pol, indent=2), encoding="utf-8")
        console.print(f"[green]wrote[/] {generate_policy}")
    if save_baseline:
        console.print(f"[green]baseline saved[/] {save_baseline}")

    if fail_on is not None:
        worst = report.summary.max_severity
        if report.summary.total and worst >= fail_on:
            err.print(
                f"[bold red]gate failed:[/] highest severity {worst.value} ≥ threshold {fail_on.value}"
            )
            raise typer.Exit(1)

    raise typer.Exit(0)


def main() -> None:  # console-script entry point
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
