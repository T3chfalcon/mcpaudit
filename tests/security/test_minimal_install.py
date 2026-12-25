"""The CLI must work without the optional `server` and `ai` extras, and without any
Claude/Anthropic dependency (REQUIREMENTS FR-CLI-04, FR-AI-05; brief section 13)."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

OPTIONAL = ("fastapi", "starlette", "uvicorn", "multipart", "python_multipart", "anthropic")
FIXTURE = Path(__file__).parents[1] / "fixtures" / "library" / "suspicious"


@pytest.fixture
def without_extras(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):  # type: ignore[no-untyped-def]
    saved = {k: v for k, v in sys.modules.items() if k == "mcpaudit" or k.startswith("mcpaudit.")}
    for name in list(sys.modules):
        if name == "mcpaudit" or name.startswith("mcpaudit."):
            del sys.modules[name]
        if name.split(".")[0] in OPTIONAL:
            monkeypatch.delitem(sys.modules, name)
    for name in OPTIONAL:
        monkeypatch.setitem(sys.modules, name, None)  # import -> ImportError
    monkeypatch.setenv("MCPAUDIT_HOME", str(tmp_path / "home"))
    try:
        yield importlib.import_module("mcpaudit.cli.main")
    finally:
        for name in list(sys.modules):
            if name == "mcpaudit" or name.startswith("mcpaudit."):
                del sys.modules[name]
        sys.modules.update(saved)


def test_cli_scans_and_reports_without_optional_extras(without_extras, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    cli = without_extras
    assert "fastapi" not in {m.split(".")[0] for m in sys.modules if sys.modules[m] is not None}
    runner = CliRunner()
    r = runner.invoke(cli.app, ["scan", str(FIXTURE), "-f", "json", "--scan-id", "minimal"])
    assert r.exit_code == 1, r.output
    assert json.loads(r.stdout)["summary"]["risk_rating"] == "critical"
    for fmt in ("markdown", "html", "sarif"):
        assert runner.invoke(cli.app, ["report", "minimal", "-f", fmt]).exit_code == 0
    assert runner.invoke(cli.app, ["rules", "list"]).exit_code == 0
    assert runner.invoke(cli.app, ["history", "list"]).exit_code == 0


def test_optional_features_fail_clearly_without_extras(without_extras) -> None:  # type: ignore[no-untyped-def]
    cli = without_extras
    runner = CliRunner()
    serve = runner.invoke(cli.app, ["serve"])
    assert serve.exit_code == 3 and "mcpaudit[server]" in serve.stderr
    runner.invoke(cli.app, ["scan", str(FIXTURE), "--scan-id", "m2", "-q"])
    explain = runner.invoke(cli.app, ["explain", "m2"])
    assert explain.exit_code == 3 and "mcpaudit[ai]" in explain.stderr
    dry = runner.invoke(
        cli.app, ["explain", "m2", "--dry-run"]
    )  # building the request needs no SDK
    assert dry.exit_code == 0
