"""Smoke and behavior tests for the CLI skeleton and Rich logging."""

import logging

import pytest
from rich.logging import RichHandler
from typer.testing import CliRunner

from osint_toolkit import __version__
from osint_toolkit.cli import app, configure_logging

runner = CliRunner()


def test_help_lists_all_commands() -> None:
    """`osint --help` exits cleanly and lists all six Phase 0 commands."""
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("domain", "ip", "file", "history", "show", "report"):
        assert command in result.stdout


def test_version_flag_prints_version() -> None:
    """`osint --version` prints the package version and exits cleanly."""
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


@pytest.mark.parametrize(
    "args",
    [
        ["file"],
        ["file", "sample.pdf"],
        ["history"],
        ["show"],
        ["show", "1"],
        ["report"],
        ["report", "1"],
    ],
)
def test_stub_commands_report_not_implemented(args: list[str]) -> None:
    """Every stub command prints 'not implemented yet' and exits 0."""
    result = runner.invoke(app, args)
    assert result.exit_code == 0
    assert "not implemented yet" in result.stdout


def test_verbose_flag_enables_debug_logging(caplog: pytest.LogCaptureFixture) -> None:
    """`--verbose` configures the package logger with RichHandler at DEBUG level."""
    configure_logging(verbose=False)
    caplog.clear()

    result = runner.invoke(app, ["--verbose", "history"])

    logger = logging.getLogger("osint_toolkit")
    assert result.exit_code == 0
    assert logger.level == logging.DEBUG
    assert any(isinstance(handler, RichHandler) for handler in logger.handlers)
    assert "Verbose logging enabled." in caplog.text


def test_default_logging_suppresses_debug(caplog: pytest.LogCaptureFixture) -> None:
    """Without `--verbose`, the package logger stays at WARNING level."""
    configure_logging(verbose=True)
    caplog.clear()

    result = runner.invoke(app, ["history"])

    assert result.exit_code == 0
    assert logging.getLogger("osint_toolkit").level == logging.WARNING
    assert "Verbose logging enabled." not in caplog.text
