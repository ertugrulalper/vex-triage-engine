"""Typer + Rich command-line interface for VEX Triage Engine."""

from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from vex_triage import __version__
from vex_triage.config import ProviderName, load_settings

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


@app.command("parsers")
def parsers_command() -> None:
    """List scanner report parsers (Phase 2 wiring target)."""
    table = Table(title="Planned Scanner Parsers (Phase 2)", show_header=True)
    table.add_column("Scanner", style="bold cyan")
    table.add_column("Category", style="magenta")
    table.add_column("Status", style="yellow")

    table.add_row("Trivy", "SCA / Container", "Planned (Phase 2)")
    table.add_row("OWASP ZAP", "DAST", "Planned (Phase 2)")
    table.add_row("Invicti", "DAST", "Planned (Phase 2)")
    table.add_row("SARIF v2.1.0", "Universal SAST/DAST", "Planned (Phase 2)")

    console.print(table)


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
