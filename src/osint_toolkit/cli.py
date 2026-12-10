"""Command-line interface for the OSINT Investigation Toolkit."""

import logging
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.logging import RichHandler

from osint_toolkit import __version__
from osint_toolkit.config import get_settings
from osint_toolkit.http import HttpClient
from osint_toolkit.models import ModuleStatus, Target, TargetType
from osint_toolkit.modules.base import ModuleContext, registry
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


class GeoProviderChoice(StrEnum):
    """Selectable geolocation providers for the `ip` command."""

    IP_API = "ip-api"
    IPWHO_IS = "ipwho.is"

app = typer.Typer(
    name="osint",
    help="Passive OSINT investigation toolkit for domains, IP addresses, and files.",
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


def _not_implemented() -> None:
    Console().print("not implemented yet")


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
) -> None:
    """Investigate a domain name using passive OSINT sources."""
    console = Console()
    try:
        normalized = normalize_domain(target)
    except DomainValidationError as exc:
        console.print(f"[red]Invalid domain:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    # Ensure all domain modules are imported and registered.
    import osint_toolkit.modules.domain  # noqa: F401

    settings = get_settings()
    domain_target = Target(type=TargetType.DOMAIN, value=normalized)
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
        results = [registry.run(name, domain_target, ctx) for name in DOMAIN_MODULE_ORDER]

    render_domain_summary(console, normalized, results)

    if any(res.status != ModuleStatus.OK for res in results):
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
    with HttpClient(settings=settings, use_cache=cache) as http_client:
        ctx = ModuleContext(
            settings=settings,
            http_client=http_client,
            passive_only=True,
        )
        result = IpModule(geo_provider=provider).execute(ip_target, ctx)

    render_ip_summary(console, normalized, result)

    if result.status != ModuleStatus.OK:
        raise typer.Exit(code=1)


@app.command()
def file(
    path: Annotated[
        Path,
        typer.Argument(help="Path to the image, PDF, or Office file to inspect."),
    ],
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
        result = MetadataModule().execute(file_target, ctx)

    render_file_summary(console, resolved, result)

    if result.status != ModuleStatus.OK:
        raise typer.Exit(code=1)


@app.command()
def history() -> None:
    """List saved investigations."""
    _not_implemented()


@app.command()
def show(
    investigation_id: Annotated[
        int | None,
        typer.Argument(help="ID of the saved investigation to display."),
    ] = None,
) -> None:
    """Display a saved investigation."""
    _not_implemented()


@app.command()
def report(
    investigation_id: Annotated[
        int | None,
        typer.Argument(help="ID of the saved investigation to export."),
    ] = None,
) -> None:
    """Export an investigation report."""
    _not_implemented()
