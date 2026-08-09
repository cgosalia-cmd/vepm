"""CLI tests."""

from click.testing import CliRunner

from vepm.cli.main import cli


def test_cli_version() -> None:
    runner = CliRunner()
    result = runner.invoke(cli, ["version"])
    assert result.exit_code == 0
    assert result.output.strip()


def test_cli_analyze_json() -> None:
    runner = CliRunner()
    result = runner.invoke(cli, ["analyze", "--format", "json"])
    assert result.exit_code == 0
    assert "no-policies" in result.output
