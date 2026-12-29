"""Typer + Rich command-line interface for VEX Triage Engine."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Annotated, Final

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from vex_triage import __version__
from vex_triage.config import ProviderName, load_settings
from vex_triage.models import NormalizedFinding, Severity
from vex_triage.parsers import ParserError, create_default_registry

_PREVIEW_LIMIT: Final[int] = 20

_SEVERITY_ORDER: Final[tuple[Severity, ...]] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
    Severity.UNKNOWN,
)

_SEVERITY_RANK: Final[dict[Severity, int]] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
    Severity.UNKNOWN: 0,
}

_SEVERITY_STYLE: Final[dict[Severity, str]] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "blue",
    Severity.UNKNOWN: "dim",
}

app = typer.Typer(
    name="vex-triage",
    help="Model-agnostic DevSecOps vulnerability triage engine for CycloneDX v1.6 VEX.",
    no_args_is_help=True,
    add_completion=False,
)

console = Console()
err_console = Console(stderr=True)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"vex-triage {__version__}")
        raise typer.Exit(code=0)


@app.callback()
def main_callback(
    version_flag: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            help="Show the vex-triage version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """VEX Triage Engine CLI root callback."""
    _ = version_flag


@app.command("version")
def version_command() -> None:
    """Display the installed vex-triage package version."""
    console.print(f"vex-triage [bold cyan]{__version__}[/bold cyan]")


@app.command("check-config")
def check_config_command(
    provider: Annotated[
        ProviderName | None,
        typer.Option("--provider", help="Override LLM_PROVIDER."),
    ] = None,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="Override LLM_BASE_URL."),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option("--model", help="Override LLM_MODEL."),
    ] = None,
    timeout_seconds: Annotated[
        float | None,
        typer.Option("--timeout", help="Override LLM_TIMEOUT_SECONDS."),
    ] = None,
    max_concurrency: Annotated[
        int | None,
        typer.Option("--max-concurrency", help="Override LLM_MAX_CONCURRENCY (1..50)."),
    ] = None,
    verify_tls: Annotated[
        bool | None,
        typer.Option(
            "--verify-tls/--no-verify-tls",
            help="Override LLM_VERIFY_TLS (strictly true by default).",
        ),
    ] = None,
) -> None:
    """Validate configuration and display a redacted summary without leaking secrets."""
    try:
        settings = load_settings(
            provider=provider,
            base_url=base_url,
            model=model,
            timeout_seconds=timeout_seconds,
            max_concurrency=max_concurrency,
            verify_tls=verify_tls,
        )
    except ValidationError as exc:
        err_console.print("[bold red]Configuration validation failed:[/bold red]")
        for error in exc.errors():
            loc = ".".join(str(part) for part in error.get("loc", ()))
            err_console.print(f"  - [bold]{loc}[/bold]: {error.get('msg', 'Invalid value')}")
        raise typer.Exit(code=1) from None

    summary = settings.masked_summary()
    table = Table(title="VEX Triage Engine Configuration (Redacted)", show_header=True)
    table.add_column("Setting", style="bold cyan", no_wrap=True)
    table.add_column("Value", style="white")

    setting_labels = [
        ("LLM_PROVIDER", str(summary["llm_provider"])),
        ("LLM_BASE_URL", str(summary["llm_base_url"])),
        ("LLM_MODEL", str(summary["llm_model"])),
        ("LLM_API_KEY", str(summary["llm_api_key"])),
        ("LLM_TIMEOUT_SECONDS", f"{summary['llm_timeout_seconds']}s"),
        ("LLM_MAX_CONCURRENCY", str(summary["llm_max_concurrency"])),
        ("LLM_VERIFY_TLS", str(summary["llm_verify_tls"])),
    ]
    for key, val in setting_labels:
        table.add_row(key, val)

    console.print(table)

    if not settings.llm_verify_tls:
        err_console.print(
            "[bold yellow]Warning:[/bold yellow] TLS certificate verification is DISABLED "
            "(LLM_VERIFY_TLS=false). Enable TLS verification for production workloads."
        )

    if (
        settings.llm_provider == ProviderName.OPENAI_COMPAT
        and settings.llm_api_key is None
        and not settings.is_local_endpoint()
    ):
        err_console.print(
            "[bold yellow]Notice:[/bold yellow] LLM_API_KEY is not set for non-local "
            "OpenAI-compatible endpoint."
        )

    runtime_errors = settings.runtime_validation_errors()
    if runtime_errors:
        err_console.print("[bold red]Triage runtime readiness errors:[/bold red]")
        for item in runtime_errors:
            err_console.print(f"  - {item}")
        raise typer.Exit(code=1)

    console.print("[bold green]Configuration is valid and ready for triage.[/bold green]")


def _format_target_cell(finding: NormalizedFinding) -> str:
    """Format component/version or location for concise CLI table display."""
    if finding.component and finding.version:
        return f"{finding.component}@{finding.version}"
    if finding.component:
        return finding.component
    if finding.location:
        return finding.location
    return "-"


@app.command("parsers")
def parsers_command() -> None:
    """List all registered vulnerability report parsers in detection priority order."""
    registry = create_default_registry()
    table = Table(title="Registered Scanner Parsers", show_header=True)
    table.add_column("Key", style="bold cyan", no_wrap=True)
    table.add_column("Scanner", style="bold white", no_wrap=True)
    table.add_column("Formats", style="magenta", no_wrap=True)
    table.add_column("Description", style="white")

    for parser in registry.list_parsers():
        formats = ", ".join(parser.supported_extensions)
        table.add_row(parser.name, parser.display_name, formats, parser.description)

    console.print(table)


@app.command("inspect")
def inspect_command(
    report_file: Annotated[
        Path,
        typer.Argument(
            help="Path to the vulnerability scanner JSON, JSONL, or SARIF report file.",
        ),
    ],
    scanner: Annotated[
        str,
        typer.Option(
            "--scanner",
            help="Scanner parser key (e.g., sarif, trivy, zap, grype, nuclei, invicti) or 'auto'.",
        ),
    ] = "auto",
    severity: Annotated[
        Severity | None,
        typer.Option(
            "--severity",
            help="Minimum severity threshold to include (critical, high, medium, low, info).",
            case_sensitive=False,
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit raw normalized findings as JSON instead of formatted tables.",
        ),
    ] = False,
) -> None:
    """Parse and inspect a local scanner report without invoking any LLM."""
    registry = create_default_registry()
    try:
        parser_key, findings = registry.parse_file(report_file, scanner=scanner)
    except ParserError as exc:
        err_console.print(f"[bold red]Parse error:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=1) from None

    total_count = len(findings)
    if severity is not None:
        min_rank = _SEVERITY_RANK[severity]
        filtered_findings = [f for f in findings if _SEVERITY_RANK[f.severity] >= min_rank]
    else:
        filtered_findings = findings

    sorted_findings = sorted(
        filtered_findings,
        key=lambda item: _SEVERITY_RANK[item.severity],
        reverse=True,
    )

    counts = Counter(item.severity for item in sorted_findings)
    severity_breakdown = {sev.value: counts.get(sev, 0) for sev in _SEVERITY_ORDER}

    if json_output:
        payload = {
            "file": str(report_file),
            "parser": parser_key,
            "total_findings": total_count,
            "filtered_findings": len(sorted_findings),
            "severity_counts": severity_breakdown,
            "findings": [item.model_dump(mode="json") for item in sorted_findings],
        }
        typer.echo(json.dumps(payload, indent=2))
        return

    parser_obj = registry.get_parser(parser_key)
    breakdown_parts = [
        f"[{_SEVERITY_STYLE[sev]}]{sev.value.upper()}: {counts.get(sev, 0)}[/]"
        for sev in _SEVERITY_ORDER
        if counts.get(sev, 0) > 0 or sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
    ]

    summary_lines = [
        f"[bold]File:[/bold] {escape(str(report_file))}",
        (
            f"[bold]Detected Parser:[/bold] [cyan]{escape(parser_obj.display_name)}[/cyan] "
            f"([dim]{escape(parser_key)}[/dim])"
        ),
        (
            f"[bold]Findings:[/bold] {len(sorted_findings)} shown / {total_count} total"
            if severity is not None
            else f"[bold]Total Findings:[/bold] {total_count}"
        ),
        f"[bold]Severity Breakdown:[/bold] {'  '.join(breakdown_parts)}",
    ]
    console.print(
        Panel(
            "\n".join(summary_lines),
            title="Scan Report Inspection",
            border_style="cyan",
        )
    )

    if not sorted_findings:
        console.print("[yellow]No findings matched the specified criteria.[/yellow]")
        return

    preview = sorted_findings[:_PREVIEW_LIMIT]
    table = Table(
        title=f"Top Findings Preview ({len(preview)} of {len(sorted_findings)})",
        show_header=True,
    )
    table.add_column("Severity", no_wrap=True)
    table.add_column("ID", style="bold cyan", no_wrap=True)
    table.add_column("Title", style="white")
    table.add_column("Target", style="magenta", overflow="fold")
    table.add_column("CWE", style="dim", no_wrap=True)
    table.add_column("Scanner", style="green", no_wrap=True)

    for finding in preview:
        sev_style = _SEVERITY_STYLE[finding.severity]
        table.add_row(
            f"[{sev_style}]{finding.severity.value.upper()}[/{sev_style}]",
            escape(finding.id),
            escape(finding.title),
            escape(_format_target_cell(finding)),
            escape(finding.cwe or "-"),
            escape(finding.scanner),
        )

    console.print(table)
    if len(sorted_findings) > _PREVIEW_LIMIT:
        remaining = len(sorted_findings) - _PREVIEW_LIMIT
        console.print(
            f"[dim]... {remaining} additional finding(s) omitted from preview. "
            "Use --json to inspect all normalized findings.[/dim]"
        )


@app.command("triage")
def triage_command(
    report_file: Annotated[
        Path,
        typer.Argument(
            help="Path to the vulnerability scanner JSON/SARIF report file.",
        ),
    ],
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Destination path for CycloneDX v1.6 VEX output."),
    ] = None,
    provider: Annotated[
        ProviderName | None,
        typer.Option("--provider", help="Override LLM_PROVIDER."),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option("--model", help="Override LLM_MODEL."),
    ] = None,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="Override LLM_BASE_URL."),
    ] = None,
    max_concurrency: Annotated[
        int | None,
        typer.Option("--max-concurrency", help="Override LLM_MAX_CONCURRENCY (1..50)."),
    ] = None,
    verify_tls: Annotated[
        bool | None,
        typer.Option("--verify-tls/--no-verify-tls", help="Override LLM_VERIFY_TLS."),
    ] = None,
) -> None:
    """Run LLM-assisted VEX triage on a scanner report (wired in Phases 2 & 3)."""
    _ = (output, provider, model, base_url, max_concurrency, verify_tls)
    console.print(
        Panel(
            f"Scanner parser and CycloneDX v1.6 VEX exporter pipeline for "
            f"[bold]{report_file}[/bold] will be wired in Phases 2 and 3.",
            title="VEX Triage Pipeline (Stub)",
            border_style="yellow",
        )
    )
