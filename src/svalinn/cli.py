"""Command-line entry point.

Commands that are not built yet fail closed: they print which milestone adds
them and exit with INCOMPLETE (3), so a CI job wired up early can never pass
by accident.
"""

from typing import Annotated, NoReturn

import typer

from svalinn import __version__
from svalinn.exitcodes import ExitCode

app = typer.Typer(
    name="svalinn",
    help="Evidence-first security regression testing for Python AI agents.",
    no_args_is_help=True,
    add_completion=False,
)
register_app = typer.Typer(help="Work with the 37-risk register.", no_args_is_help=True)
app.add_typer(register_app, name="register")


def _not_built(command: str, milestone: str) -> NoReturn:
    typer.echo(
        f"svalinn {command}: not implemented yet (planned in {milestone}). Exiting INCOMPLETE.",
        err=True,
    )
    raise typer.Exit(code=ExitCode.INCOMPLETE)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"svalinn {__version__}")
        raise typer.Exit(code=ExitCode.OK)


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """Svalinn command-line interface."""


@app.command()
def scan() -> None:
    """Static scan of a repository (runs inside the hardened container)."""
    _not_built("scan", "M3")


@app.command()
def probe() -> None:
    """Grey-box probes against an app you own, in a non-production environment."""
    _not_built("probe", "M2")


@app.command()
def report() -> None:
    """Merge evidence and render JSON, SARIF and terminal output."""
    _not_built("report", "M1")


@app.command()
def diff() -> None:
    """Compare against a baseline; the gate fails only on new findings."""
    _not_built("diff", "M1")


@app.command()
def verify() -> None:
    """Check a report's stamp."""
    _not_built("verify", "M1")


@register_app.command("validate")
def register_validate() -> None:
    """Validate the risk register YAML."""
    _not_built("register validate", "M0.3")


def main() -> None:
    app()
