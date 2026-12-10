"""Command-line interface for the OSINT Investigation Toolkit."""

import logging
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table

from osint_toolkit import __version__
from osint_toolkit.config import get_settings
from osint_toolkit.engine.runner import run_investigation
from osint_toolkit.http import HttpClient
from osint_toolkit.models import (
    EntityType,
    Investigation,
    ModuleResult,
    ModuleStatus,
    NotableFinding,
    Target,
    TargetType,
)
from osint_toolkit.modules.base import ModuleContext
from osint_toolkit.modules.domain.render import MODULE_ORDER as DOMAIN_MODULE_ORDER
from osint_toolkit.modules.domain.render import render_domain_summary
from osint_toolkit.modules.domain.validation import DomainValidationError, normalize_domain
from osint_toolkit.modules.ip import (
    IpApiProvider,
    IpModule,
    IpValidationError,
    IpWhoIsProvider,
    normalize_public_ip,
    render_ip_summary,
)
from osint_toolkit.modules.metadata import (
    FileValidationError,
    MetadataModule,
    render_file_summary,
    validate_file_path,
)
from osint_toolkit.reporting import (
    compute_json_report_sha256,
    render_json_report,
    resolve_report_output_path,
    write_html_report,
    write_json_report,
)
from osint_toolkit.storage.repository import InvestigationRepository


class GeoProviderChoice(StrEnum):
    """Selectable geolocation providers for the `ip` command."""

    IP_API = "ip-api"
    IPWHO_IS = "ipwho.is"


class ReportFormat(StrEnum):
    """Supported export formats for `osint report`."""

    HTML = "html"
    JSON = "json"

app = typer.Typer(
    name="osint",
    help=(
        "Passive OSINT investigation toolkit for domains, IP addresses, and files. "
        "Use only on targets you own or have written permission to assess."
    ),
    epilog="Exit codes: 0 = success, 1 = partial results/module errors, 2 = invalid input.",
    no_args_is_help=True,
)


def configure_logging(verbose: bool = False) -> logging.Logger:
    """Configure Rich logging for the toolkit package logger."""
    logger = logging.getLogger("osint_toolkit")
    level = logging.DEBUG if verbose else logging.WARNING

    logger.handlers.clear()
    handler = RichHandler(
        console=Console(stderr=True),
        rich_tracebacks=True,
        show_path=verbose,
    )
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter("%(message)s"))

    logger.addHandler(handler)
    logger.setLevel(level)
    return logger


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"osint-toolkit {__version__}")
        raise typer.Exit()


def _extract_ip_from_result(result: ModuleResult) -> str:
    for entity in result.entities:
        if entity.type == EntityType.IP:
            return entity.value
    return "unknown"


def _render_notable_findings(console: Console, notable: list[NotableFinding]) -> None:
    if not notable:
        console.print("\n[bold]Notable Findings:[/bold] None")
        return

    table = Table(title="Notable Findings", show_header=True, header_style="bold yellow")
    table.add_column("Severity", style="bold")
    table.add_column("Finding")
    table.add_column("Explanation")
    for item in notable:
        table.add_row(item.severity.value.upper(), item.title, item.explanation)
    console.print(table)


def _export_runtime_reports(
    console: Console,
    investigation: Investigation,
    *,
    html_out: Path | None,
    json_out: Path | None,
    save_default_reports: bool,
) -> None:
    write_json = json_out is not None or save_default_reports
    write_html = html_out is not None or save_default_reports
    if not write_json and not write_html:
        return

    json_sha: str | None = None
    if write_json:
        resolved_json = resolve_report_output_path(json_out, investigation.target, "json")
        _, json_sha = write_json_report(investigation, resolved_json)
        console.print(f"[green]JSON report:[/green] {resolved_json}")

    if write_html:
        if json_sha is None:
            json_sha = compute_json_report_sha256(render_json_report(investigation))
        resolved_html = resolve_report_output_path(html_out, investigation.target, "html")
        write_html_report(investigation, resolved_html, json_sha256=json_sha)
        console.print(f"[green]HTML report:[/green] {resolved_html}")


def _render_investigation_tables(console: Console, investigation: Investigation) -> None:
    if investigation.target.type == TargetType.DOMAIN:
        domain_results = [r for r in investigation.results if r.module != "ip"]
        ip_results = [r for r in investigation.results if r.module == "ip"]
        render_domain_summary(console, investigation.target.value, domain_results)
        for ip_res in ip_results:
            render_ip_summary(console, _extract_ip_from_result(ip_res), ip_res)
    elif investigation.target.type == TargetType.IP:
        for ip_res in investigation.results:
            render_ip_summary(console, investigation.target.value, ip_res)
    elif investigation.target.type == TargetType.FILE:
        for file_res in investigation.results:
            render_file_summary(console, Path(investigation.target.value), file_res)

    _render_notable_findings(console, investigation.notable_findings)


@app.callback()
def main(
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose",
            "-v",
            help="Enable verbose debug logging.",
        ),
    ] = False,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the toolkit version and exit.",
        ),
    ] = False,
) -> None:
    """OSINT Investigation Toolkit CLI."""
    configure_logging(verbose=verbose)
    logging.getLogger("osint_toolkit").debug("Verbose logging enabled.")


@app.command()
def domain(
    target: Annotated[
        str,
        typer.Argument(help="Domain name to investigate."),
    ],
    passive_only: Annotated[
        bool,
        typer.Option(
            "--passive-only",
            help="Skip direct contact with the target (no TLS handshake or web requests).",
        ),
    ] = False,
    resolve_subdomains: Annotated[
        bool,
        typer.Option(
            "--resolve-subdomains",
            help="Resolve up to 100 discovered subdomains via plain DNS queries.",
        ),
    ] = False,
    allow_private: Annotated[
        bool,
        typer.Option(
            "--allow-private",
            help="Allow target-derived requests to resolve to loopback or private addresses.",
        ),
    ] = False,
    cache: Annotated[
        bool,
        typer.Option(
            "--cache/--no-cache",
            help="Use the 1-hour on-disk HTTP cache.",
        ),
    ] = False,
    depth: Annotated[
        int,
        typer.Option(
            "--depth",
            min=0,
            max=1,
            help="Pivot depth: 1 resolves A/AAAA IPs (default), 0 disables pivoting.",
        ),
    ] = 1,
    html: Annotated[
        Path | None,
        typer.Option(
            "--html",
            help="Write a self-contained HTML report to this path.",
        ),
    ] = None,
    json_out: Annotated[
        Path | None,
        typer.Option(
            "--json",
            help="Write a JSON report to this path.",
        ),
    ] = None,
    reports: Annotated[
        bool,
        typer.Option(
            "--reports",
            help="Write both HTML and JSON reports to reports/<target>-<timestamp>.*",
        ),
    ] = False,
) -> None:
    """Investigate a domain name using passive OSINT sources."""
    console = Console()
    try:
        normalized = normalize_domain(target)
    except DomainValidationError as exc:
        console.print(f"[red]Invalid domain:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    settings = get_settings()
    domain_target = Target(type=TargetType.DOMAIN, value=normalized)
    flags = {
        "passive_only": passive_only,
        "resolve_subdomains": resolve_subdomains,
        "allow_private": allow_private,
        "cache": cache,
        "depth": depth,
    }
    with HttpClient(
        settings=settings,
        allow_private=allow_private,
        use_cache=cache,
    ) as http_client:
        ctx = ModuleContext(
            settings=settings,
            http_client=http_client,
            passive_only=passive_only,
            allow_private=allow_private,
            resolve_subdomains=resolve_subdomains,
        )
        investigation = run_investigation(
            domain_target,
            ctx,
            depth=depth,
            flags=flags,
            module_names=DOMAIN_MODULE_ORDER,
        )

    _render_investigation_tables(console, investigation)
    console.print(f"\n[green]Saved as investigation #{investigation.id}[/green]")
    _export_runtime_reports(
        console,
        investigation,
        html_out=html,
        json_out=json_out,
        save_default_reports=reports,
    )

    if any(res.status != ModuleStatus.OK for res in investigation.results):
        raise typer.Exit(code=1)


@app.command()
def ip(
    target: Annotated[
        str,
        typer.Argument(help="Public IPv4 or IPv6 address to investigate."),
    ],
    geo_provider: Annotated[
        GeoProviderChoice,
        typer.Option(
            "--geo-provider",
            help="Approximate geolocation provider to query.",
        ),
    ] = GeoProviderChoice.IP_API,
    cache: Annotated[
        bool,
        typer.Option(
            "--cache/--no-cache",
            help="Use the 1-hour on-disk HTTP cache.",
        ),
    ] = False,
    html: Annotated[
        Path | None,
        typer.Option(
            "--html",
            help="Write a self-contained HTML report to this path.",
        ),
    ] = None,
    json_out: Annotated[
        Path | None,
        typer.Option(
            "--json",
            help="Write a JSON report to this path.",
        ),
    ] = None,
    reports: Annotated[
        bool,
        typer.Option(
            "--reports",
            help="Write both HTML and JSON reports to reports/<target>-<timestamp>.*",
        ),
    ] = False,
) -> None:
    """Investigate a public IPv4 or IPv6 address."""
    console = Console()
    try:
        normalized = normalize_public_ip(target)
    except IpValidationError as exc:
        console.print(f"[red]Invalid IP address:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    provider = (
        IpWhoIsProvider() if geo_provider == GeoProviderChoice.IPWHO_IS else IpApiProvider()
    )
    settings = get_settings()
    ip_target = Target(type=TargetType.IP, value=normalized)
    flags = {"geo_provider": geo_provider.value, "cache": cache}
    with HttpClient(settings=settings, use_cache=cache) as http_client:
        ctx = ModuleContext(
            settings=settings,
            http_client=http_client,
            passive_only=True,
        )
        investigation = run_investigation(
            ip_target,
            ctx,
            depth=0,
            flags=flags,
            modules=[IpModule(geo_provider=provider)],
        )

    _render_investigation_tables(console, investigation)
    console.print(f"\n[green]Saved as investigation #{investigation.id}[/green]")
    _export_runtime_reports(
        console,
        investigation,
        html_out=html,
        json_out=json_out,
        save_default_reports=reports,
    )

    if any(res.status != ModuleStatus.OK for res in investigation.results):
        raise typer.Exit(code=1)


@app.command()
def file(
    path: Annotated[
        Path,
        typer.Argument(help="Path to the image, PDF, or Office file to inspect."),
    ],
    html: Annotated[
        Path | None,
        typer.Option(
            "--html",
            help="Write a self-contained HTML report to this path.",
        ),
    ] = None,
    json_out: Annotated[
        Path | None,
        typer.Option(
            "--json",
            help="Write a JSON report to this path.",
        ),
    ] = None,
    reports: Annotated[
        bool,
        typer.Option(
            "--reports",
            help="Write both HTML and JSON reports to reports/<target>-<timestamp>.*",
        ),
    ] = False,
) -> None:
    """Extract offline metadata from a local file."""
    console = Console()
    try:
        resolved = validate_file_path(path)
    except (FileValidationError, OSError) as exc:
        console.print(f"[red]Invalid file:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    settings = get_settings()
    file_target = Target(type=TargetType.FILE, value=str(resolved))
    with HttpClient(settings=settings) as http_client:
        ctx = ModuleContext(
            settings=settings,
            http_client=http_client,
            passive_only=True,
        )
        investigation = run_investigation(
            file_target,
            ctx,
            depth=0,
            modules=[MetadataModule()],
        )

    _render_investigation_tables(console, investigation)
    console.print(f"\n[green]Saved as investigation #{investigation.id}[/green]")
    _export_runtime_reports(
        console,
        investigation,
        html_out=html,
        json_out=json_out,
        save_default_reports=reports,
    )

    if any(res.status != ModuleStatus.OK for res in investigation.results):
        raise typer.Exit(code=1)


@app.command()
def history(
    limit: Annotated[
        int,
        typer.Option(
            "--limit",
            min=1,
            max=500,
            help="Maximum number of past investigations to display.",
        ),
    ] = 50,
) -> None:
    """List saved investigations."""
    console = Console()
    settings = get_settings()
    summaries = InvestigationRepository(db_path=settings.db_path).list_history(limit=limit)

    if not summaries:
        console.print("No saved investigations found.")
        return

    table = Table(title="Investigation History", show_header=True, header_style="bold cyan")
    table.add_column("ID", justify="right", style="bold")
    table.add_column("Target")
    table.add_column("Type")
    table.add_column("Date (UTC)")
    table.add_column("Findings", justify="right")
    table.add_column("Notable", justify="right")

    for row in summaries:
        table.add_row(
            str(row.id),
            row.target_value,
            row.target_type.value,
            row.started_at.strftime("%Y-%m-%d %H:%M:%SZ"),
            str(row.finding_count),
            str(row.notable_count),
        )
    console.print(table)


@app.command()
def show(
    investigation_id: Annotated[
        int,
        typer.Argument(help="ID of the saved investigation to display."),
    ],
) -> None:
    """Display a saved investigation in full."""
    console = Console()
    settings = get_settings()
    investigation = InvestigationRepository(db_path=settings.db_path).get(investigation_id)

    if investigation is None:
        console.print(f"[red]Investigation #{investigation_id} not found.[/red]")
        raise typer.Exit(code=2)

    meta = Table(
        title=f"Investigation #{investigation.id}",
        show_header=True,
        header_style="bold cyan",
    )
    meta.add_column("Field", style="bold")
    meta.add_column("Value")
    meta.add_row("Target", f"{investigation.target.value} ({investigation.target.type.value})")
    meta.add_row("Started (UTC)", investigation.started_at.isoformat())
    meta.add_row(
        "Finished (UTC)",
        investigation.finished_at.isoformat() if investigation.finished_at else "-",
    )
    meta.add_row(
        "Flags",
        ", ".join(f"{k}={v}" for k, v in investigation.flags.items()) or "-",
    )
    meta.add_row("Merged Findings", str(len(investigation.findings)))
    meta.add_row("Entities", str(len(investigation.entities)))
    meta.add_row("Relationships", str(len(investigation.relationships)))
    meta.add_row("Notable Findings", str(len(investigation.notable_findings)))
    console.print(meta)

    _render_investigation_tables(console, investigation)

    if investigation.entities:
        ent_table = Table(title="Merged Entities", show_header=True, header_style="bold cyan")
        ent_table.add_column("Type", style="bold")
        ent_table.add_column("Value")
        ent_table.add_column("Sources")
        for ent in investigation.entities[:50]:
            src_names = ", ".join(s.name for s in ent.sources) or "-"
            ent_table.add_row(ent.type.value, ent.value, src_names)
        if len(investigation.entities) > 50:
            ent_table.add_row("...", f"+{len(investigation.entities) - 50} more", "")
        console.print(ent_table)

    if investigation.relationships:
        rel_table = Table(title="Relationships", show_header=True, header_style="bold cyan")
        rel_table.add_column("Source")
        rel_table.add_column("Kind", style="bold")
        rel_table.add_column("Destination")
        for rel in investigation.relationships[:50]:
            rel_table.add_row(
                f"{rel.source.type.value}:{rel.source.value}",
                rel.kind,
                f"{rel.destination.type.value}:{rel.destination.value}",
            )
        if len(investigation.relationships) > 50:
            rel_table.add_row("...", f"+{len(investigation.relationships) - 50} more", "")
        console.print(rel_table)


@app.command()
def report(
    investigation_id: Annotated[
        int,
        typer.Argument(help="ID of the saved investigation to export."),
    ],
    report_format: Annotated[
        ReportFormat,
        typer.Option(
            "--format",
            "-f",
            help="Report output format: html or json.",
        ),
    ] = ReportFormat.HTML,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Destination file path (defaults to reports/<target>-<UTC timestamp>.<ext>).",
        ),
    ] = None,
) -> None:
    """Export a saved investigation as an HTML or JSON report."""
    console = Console()
    settings = get_settings()
    investigation = InvestigationRepository(db_path=settings.db_path).get(investigation_id)

    if investigation is None:
        console.print(f"[red]Investigation #{investigation_id} not found.[/red]")
        raise typer.Exit(code=2)

    out_path = resolve_report_output_path(
        output,
        investigation.target,
        report_format.value,
    )
    if report_format == ReportFormat.JSON:
        write_json_report(investigation, out_path)
        console.print(f"[green]JSON report written to[/green] {out_path}")
    else:
        json_sha = compute_json_report_sha256(render_json_report(investigation))
        write_html_report(investigation, out_path, json_sha256=json_sha)
        console.print(f"[green]HTML report written to[/green] {out_path}")
