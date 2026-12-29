"""Typer + Rich command-line interface for VEX Triage Engine."""

from __future__ import annotations

import asyncio
import json
import os
from collections import Counter
from pathlib import Path
from typing import Annotated, Final

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from vex_triage import __version__
from vex_triage.config import ProviderName, load_settings
from vex_triage.engine import (
    DEFAULT_CACHE_DIR,
    SecretRedactor,
    TriageCache,
    TriageEngine,
    TriageProgress,
)
from vex_triage.exporters import (
    BaseExporter,
    TriageReportBundle,
    get_exporter,
    list_export_formats,
    sanitize_report_stem,
)
from vex_triage.mcp import WorkspaceBoundaryError, run_stdio_server
from vex_triage.models import NormalizedFinding, Severity, VexState
from vex_triage.parsers import ParserError, create_default_registry
from vex_triage.providers import ProviderAuthError, ProviderConfigError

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


def _make_console(*, stderr: bool = False) -> Console:
    """Create a CI-resilient Rich Console that respects NO_COLOR and non-TTY environments."""
    no_color_env = os.environ.get("NO_COLOR")
    no_color = no_color_env is not None and no_color_env != ""
    return Console(stderr=stderr, no_color=no_color)


def _version_callback(value: bool) -> None:
    if value:
        _make_console().print(f"vex-triage {__version__}")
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
    _make_console().print(f"vex-triage [bold cyan]{__version__}[/bold cyan]")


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
    out = _make_console()
    err = _make_console(stderr=True)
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
        redactor = SecretRedactor()
        err.print("[bold red]Configuration validation failed:[/bold red]")
        for error in exc.errors():
            loc = ".".join(str(part) for part in error.get("loc", ()))
            safe_msg, _ = redactor.redact_text(str(error.get("msg", "Invalid value")))
            err.print(f"  - [bold]{escape(loc)}[/bold]: {escape(safe_msg)}")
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

    out.print(table)

    if not settings.llm_verify_tls:
        err.print(
            "[bold yellow]Warning:[/bold yellow] TLS certificate verification is DISABLED "
            "(LLM_VERIFY_TLS=false). Enable TLS verification for production workloads."
        )

    if (
        settings.llm_provider == ProviderName.OPENAI_COMPAT
        and settings.llm_api_key is None
        and not settings.is_local_endpoint()
    ):
        err.print(
            "[bold yellow]Notice:[/bold yellow] LLM_API_KEY is not set for non-local "
            "OpenAI-compatible endpoint."
        )

    runtime_errors = settings.runtime_validation_errors()
    if runtime_errors:
        err.print("[bold red]Triage runtime readiness errors:[/bold red]")
        for item in runtime_errors:
            err.print(f"  - {item}")
        raise typer.Exit(code=1)

    out.print("[bold green]Configuration is valid and ready for triage.[/bold green]")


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

    _make_console().print(table)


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
    out = _make_console()
    err = _make_console(stderr=True)
    registry = create_default_registry()
    try:
        parser_key, findings = registry.parse_file(report_file, scanner=scanner)
    except ParserError as exc:
        err.print(f"[bold red]Parse error:[/bold red] {escape(str(exc))}")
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
    out.print(
        Panel(
            "\n".join(summary_lines),
            title="Scan Report Inspection",
            border_style="cyan",
        )
    )

    if not sorted_findings:
        out.print("[yellow]No findings matched the specified criteria.[/yellow]")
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

    out.print(table)
    if len(sorted_findings) > _PREVIEW_LIMIT:
        remaining = len(sorted_findings) - _PREVIEW_LIMIT
        out.print(
            f"[dim]... {remaining} additional finding(s) omitted from preview. "
            "Use --json to inspect all normalized findings.[/dim]"
        )


_VEX_STATE_STYLE: Final[dict[VexState, str]] = {
    VexState.EXPLOITABLE: "bold red",
    VexState.IN_TRIAGE: "bold yellow",
    VexState.NOT_AFFECTED: "green",
    VexState.FALSE_POSITIVE: "cyan",
    VexState.RESOLVED: "bold green",
    VexState.RESOLVED_WITH_PEDIGREE: "bold green",
}

_DEFAULT_OUTPUT_DIR: Final[Path] = Path("./vex-output")
_DEFAULT_FORMATS: Final[list[str]] = ["cyclonedx,markdown"]


def _parse_export_formats(raw_formats: list[str] | None) -> list[BaseExporter]:
    """Parse comma-separated or repeatable --format flags into deduplicated exporters."""
    entries = raw_formats if raw_formats else _DEFAULT_FORMATS
    exporters: list[BaseExporter] = []
    seen: set[str] = set()
    for entry in entries:
        for token in entry.split(","):
            cleaned = token.strip().lower()
            if not cleaned or cleaned in seen:
                continue
            exporters.append(get_exporter(cleaned))
            seen.add(cleaned)
    if not exporters:
        supported = ", ".join(list_export_formats())
        msg = f"At least one output format must be specified ({supported})."
        raise ValueError(msg)
    return exporters


def _parse_fail_on_states(raw_fail_on: str | None) -> set[VexState]:
    """Parse optional comma-separated --fail-on VEX states."""
    if raw_fail_on is None or not raw_fail_on.strip():
        return set()
    valid_map = {state.value: state for state in VexState}
    selected: set[VexState] = set()
    for token in raw_fail_on.split(","):
        cleaned = token.strip().lower()
        if not cleaned:
            continue
        state = valid_map.get(cleaned)
        if state is None:
            valid_list = ", ".join(valid_map.keys())
            msg = f"Invalid VEX state '{token.strip()}' in --fail-on. Valid states: {valid_list}."
            raise ValueError(msg)
        selected.add(state)
    return selected


@app.command("triage")
def triage_command(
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
    concurrency: Annotated[
        int | None,
        typer.Option(
            "--concurrency",
            "--max-concurrency",
            help="Override LLM_MAX_CONCURRENCY (1..50).",
        ),
    ] = None,
    verify_tls: Annotated[
        bool | None,
        typer.Option("--verify-tls/--no-verify-tls", help="Override LLM_VERIFY_TLS."),
    ] = None,
    severity: Annotated[
        Severity | None,
        typer.Option(
            "--severity",
            help="Minimum severity threshold to triage (critical, high, medium, low, info).",
            case_sensitive=False,
        ),
    ] = None,
    formats: Annotated[
        list[str] | None,
        typer.Option(
            "--format",
            "-f",
            help=(
                "Output formats (comma-separated or repeatable): "
                "cyclonedx, openvex, markdown, json."
            ),
        ),
    ] = None,
    output_dir: Annotated[
        Path,
        typer.Option(
            "--output-dir",
            "-o",
            help="Directory where VEX and summary reports will be written.",
        ),
    ] = _DEFAULT_OUTPUT_DIR,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run",
            help="Parse, filter, redact, and estimate token/cache stats without calling any LLM.",
        ),
    ] = False,
    no_cache: Annotated[
        bool,
        typer.Option(
            "--no-cache",
            help="Disable reading and writing the local deterministic triage cache.",
        ),
    ] = False,
    cache_dir: Annotated[
        Path,
        typer.Option(
            "--cache-dir",
            help="Directory for the local deterministic triage cache.",
        ),
    ] = DEFAULT_CACHE_DIR,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help=(
                "Comma-separated VEX states (e.g. 'exploitable') that cause exit code 2 "
                "for CI/CD policy gating."
            ),
        ),
    ] = None,
) -> None:
    """Run resilient async VEX triage on a scanner report and export multi-format reports."""
    out = _make_console()
    err = _make_console(stderr=True)
    try:
        selected_exporters = _parse_export_formats(formats)
        fail_on_states = _parse_fail_on_states(fail_on)
    except ValueError as exc:
        err.print(f"[bold red]Argument error:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=1) from None

    try:
        settings = load_settings(
            provider=provider,
            base_url=base_url,
            model=model,
            max_concurrency=concurrency,
            verify_tls=verify_tls,
        )
    except ValidationError as exc:
        redactor = SecretRedactor()
        err.print("[bold red]Configuration validation failed:[/bold red]")
        for error in exc.errors():
            loc = ".".join(str(part) for part in error.get("loc", ()))
            safe_msg, _ = redactor.redact_text(str(error.get("msg", "Invalid value")))
            err.print(f"  - [bold]{escape(loc)}[/bold]: {escape(safe_msg)}")
        raise typer.Exit(code=1) from None

    registry = create_default_registry()
    try:
        parser_key, all_findings = registry.parse_file(report_file, scanner=scanner)
    except ParserError as exc:
        err.print(f"[bold red]Parse error:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=1) from None

    if severity is not None:
        min_rank = _SEVERITY_RANK[severity]
        filtered_findings = [f for f in all_findings if _SEVERITY_RANK[f.severity] >= min_rank]
    else:
        filtered_findings = all_findings

    try:
        cache: TriageCache | None = None if no_cache else TriageCache(cache_dir)
    except ValueError as exc:
        err.print(f"[bold red]Cache error:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=1) from None

    engine = TriageEngine(settings, cache=cache)
    parser_obj = registry.get_parser(parser_key)

    if dry_run:
        summary = engine.dry_run(filtered_findings)
        table = Table(title="VEX Triage Dry-Run Summary (Zero Network Calls)", show_header=True)
        table.add_column("Metric", style="bold cyan", no_wrap=True)
        table.add_column("Value", style="white")

        table.add_row("Report File", escape(str(report_file)))
        table.add_row("Detected Scanner", f"{escape(parser_obj.display_name)} ({parser_key})")
        table.add_row(
            "Severity Filter",
            f">= {severity.value.upper()}" if severity is not None else "All severities",
        )
        table.add_row("Parsed Findings (Total)", str(len(all_findings)))
        table.add_row("Findings After Filter", str(summary.total_findings))
        table.add_row("Unique Findings (Deduplicated)", str(summary.unique_findings))
        table.add_row("Duplicates Skipped", str(summary.duplicate_findings))
        table.add_row("Cache Hits", str(summary.cache_hits))
        table.add_row("LLM Calls Needed", str(summary.llm_calls_needed))
        table.add_row("Secrets Redacted", str(summary.secrets_redacted))
        table.add_row("Truncated Payloads", str(summary.truncated_findings))
        table.add_row("Estimated Input Tokens", f"~{summary.estimated_input_tokens:,}")
        table.add_row("Configured Model", escape(summary.model_name))
        table.add_row("Prompt Version", escape(summary.prompt_version))
        table.add_row(
            "Cache",
            "Disabled (--no-cache)" if cache is None else escape(str(cache.cache_dir)),
        )
        table.add_row(
            "Target Formats",
            ", ".join(exp.format_name for exp in selected_exporters),
        )
        table.add_row("Output Directory", escape(str(output_dir)))
        out.print(table)
        return

    runtime_errors = settings.runtime_validation_errors()
    if runtime_errors:
        err.print("[bold red]Triage runtime readiness errors:[/bold red]")
        for item in runtime_errors:
            err.print(f"  - {escape(item)}")
        raise typer.Exit(code=1)

    progress_columns = (
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}[/bold cyan]"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
    )

    try:
        with Progress(
            *progress_columns,
            console=out,
            transient=False,
            disable=not out.is_terminal,
        ) as progress:
            task_id = progress.add_task(
                f"Triaging {parser_obj.display_name} findings",
                total=len({f.fingerprint for f in filtered_findings}),
            )

            def _on_progress(event: TriageProgress) -> None:
                status_tag = "cached" if event.from_cache else ("error" if event.failed else "llm")
                progress.update(
                    task_id,
                    completed=event.completed,
                    total=event.total,
                    description=(f"Triaging [{status_tag}] {escape(event.finding.id)}"),
                )

            run_result = asyncio.run(engine.triage(filtered_findings, on_progress=_on_progress))
    except (ProviderAuthError, ProviderConfigError) as exc:
        err.print(f"[bold red]LLM provider error:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=1) from None

    safe_stem = sanitize_report_stem(report_file.stem)
    bundle = TriageReportBundle(
        target_name=safe_stem,
        scanner=parser_key,
        findings=run_result.findings,
        results=run_result.results,
        redacted_count=run_result.redacted_count,
    )

    written_files: list[tuple[str, Path]] = []
    try:
        for exporter in selected_exporters:
            target_path = output_dir / exporter.default_filename(safe_stem)
            written_path = exporter.write(bundle, target_path)
            written_files.append((exporter.format_name, written_path))
    except (OSError, ValueError) as exc:
        err.print(f"[bold red]Export error:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=1) from None

    state_counts = bundle.state_counts()
    summary_table = Table(title="VEX Triage Summary", show_header=True)
    summary_table.add_column("VEX State / Metric", style="bold white", no_wrap=True)
    summary_table.add_column("Count", justify="right", style="cyan")

    for state in VexState:
        style = _VEX_STATE_STYLE[state]
        summary_table.add_row(f"[{style}]{state.value}[/{style}]", str(state_counts[state]))

    summary_table.add_section()
    summary_table.add_row("Total Unique Findings", str(len(run_result.results)))
    summary_table.add_row("Duplicates Skipped", str(run_result.duplicate_findings))
    summary_table.add_row("Cache Hits", str(run_result.cache_hits))
    summary_table.add_row("LLM Requests", str(run_result.llm_calls))
    summary_table.add_row("Isolated Failures (IN_TRIAGE)", str(run_result.failures))
    summary_table.add_row("Secrets Redacted", str(run_result.redacted_count))
    summary_table.add_row(
        "Tokens (Input / Output)",
        f"{run_result.total_input_tokens:,} / {run_result.total_output_tokens:,}",
    )
    out.print(summary_table)

    files_lines = [
        f"[bold cyan]{fmt}[/bold cyan]: {escape(str(path))}" for fmt, path in written_files
    ]
    out.print(
        Panel(
            "\n".join(files_lines),
            title="Generated Reports",
            border_style="green",
        )
    )

    if fail_on_states:
        matching = [item for item in run_result.results if item.state in fail_on_states]
        if matching:
            matched_states = sorted({item.state.value for item in matching})
            err.print(
                f"[bold red]CI Gate Failed:[/bold red] {len(matching)} finding(s) matched "
                f"--fail-on states ({', '.join(matched_states)})."
            )
            raise typer.Exit(code=2)


@app.command("clear-cache")
def clear_cache_command(
    cache_dir: Annotated[
        Path,
        typer.Option(
            "--cache-dir",
            help="Directory containing local deterministic triage cache entries.",
        ),
    ] = DEFAULT_CACHE_DIR,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run",
            help="Report how many cached entries exist without removing them.",
        ),
    ] = False,
) -> None:
    """Inspect or safely clear the local deterministic triage cache directory."""
    out = _make_console()
    err = _make_console(stderr=True)
    try:
        cache = TriageCache(cache_dir)
    except ValueError as exc:
        err.print(f"[bold red]Cache error:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=1) from None

    if not cache.cache_dir.exists():
        out.print(f"Cache directory does not exist: {escape(str(cache.cache_dir))}")
        return

    if dry_run:
        entries = cache.list_entries()
        out.print(
            f"Found {len(entries)} cached triage entry(ies) in {escape(str(cache.cache_dir))} "
            "(dry-run: no files removed)."
        )
        return

    try:
        removed = cache.clear()
    except (OSError, ValueError) as exc:
        err.print(f"[bold red]Failed to clear cache:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=1) from None

    out.print(f"Cleared {removed} cached triage entry(ies) from {escape(str(cache.cache_dir))}.")


@app.command("mcp")
def mcp_command(
    workspace_root: Annotated[
        Path | None,
        typer.Option(
            "--workspace-root",
            help=(
                "Canonical workspace root directory for sandboxed MCP file access "
                "(defaults to VEX_TRIAGE_WORKSPACE_ROOT or current working directory)."
            ),
        ),
    ] = None,
    transport: Annotated[
        str,
        typer.Option(
            "--transport",
            help="MCP transport protocol (only 'stdio' is supported in v1.0).",
        ),
    ] = "stdio",
) -> None:
    """Start the sandboxed stdio Model Context Protocol (MCP) server."""
    err = _make_console(stderr=True)
    normalized_transport = transport.strip().lower()
    if normalized_transport != "stdio":
        err.print(
            f"[bold red]Unsupported MCP transport:[/bold red] '{escape(transport)}'. "
            "Only 'stdio' is supported in v1.0."
        )
        raise typer.Exit(code=1)

    try:
        run_stdio_server(workspace_root=workspace_root)
    except WorkspaceBoundaryError as exc:
        err.print(f"[bold red]Workspace error:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=1) from None
