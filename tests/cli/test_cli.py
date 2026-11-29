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


def test_no_command_is_a_stub_any_more() -> None:
    """M5-B built the last one (`register validate`): none may say "not implemented"."""
    for argv in (["register", "validate"], ["--help"], ["register", "--help"]):
        assert "not implemented" not in runner.invoke(app, argv).output


@pytest.mark.parametrize("argv", [["report"], ["diff"], ["verify"], ["probe"]])
def test_built_commands_need_arguments(argv: list[str]) -> None:
    assert runner.invoke(app, argv).exit_code == ExitCode.USAGE_ERROR
