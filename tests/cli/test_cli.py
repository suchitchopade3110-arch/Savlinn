import pytest
from typer.testing import CliRunner

from svalinn import __version__
from svalinn.cli import app
from svalinn.exitcodes import ExitCode

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == ExitCode.OK
    assert __version__ in result.output


@pytest.mark.parametrize(
    "argv",
    [["scan"], ["probe"], ["report"], ["diff"], ["verify"], ["register", "validate"]],
)
def test_unbuilt_commands_fail_closed(argv: list[str]) -> None:
    """A stub must never exit 0: a CI job wired up early must not pass by accident."""
    result = runner.invoke(app, argv)
    assert result.exit_code == ExitCode.INCOMPLETE
    assert "not implemented" in result.output
