import sys
from unittest.mock import patch

import psycopg
import pytest

from infrastructure.scripts.seed_demo import main


@pytest.mark.parametrize("environment", [None, "production", "staging"])
def test_demo_command_denies_non_development_environments_without_connecting(
    environment: str | None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["seed_demo"])
    monkeypatch.setenv("QUERYPILOT_DEMO_DATABASE_URL", "must-not-be-echoed")
    if environment is None:
        monkeypatch.delenv("QUERYPILOT_ENVIRONMENT", raising=False)
    else:
        monkeypatch.setenv("QUERYPILOT_ENVIRONMENT", environment)
    with patch("infrastructure.scripts.seed_demo.psycopg.connect") as connect:
        assert main() == 2
        connect.assert_not_called()
    assert "must-not-be-echoed" not in capsys.readouterr().err


def test_demo_command_never_falls_back_to_the_control_database(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["seed_demo"])
    monkeypatch.setenv("QUERYPILOT_ENVIRONMENT", "development")
    monkeypatch.setenv("QUERYPILOT_DATABASE_URL", "must-not-be-used")
    monkeypatch.delenv("QUERYPILOT_DEMO_DATABASE_URL", raising=False)
    with patch("infrastructure.scripts.seed_demo.psycopg.connect") as connect:
        assert main() == 2
        connect.assert_not_called()
    assert "no control-database fallback" in capsys.readouterr().err.lower()


def test_demo_command_does_not_log_driver_details_or_claim_an_uncertain_commit_failed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["seed_demo"])
    monkeypatch.setenv("QUERYPILOT_ENVIRONMENT", "test")
    monkeypatch.setenv("QUERYPILOT_DEMO_DATABASE_URL", "must-not-be-echoed")
    with patch(
        "infrastructure.scripts.seed_demo.psycopg.connect",
        side_effect=psycopg.OperationalError("must-not-be-echoed"),
    ):
        assert main() == 1
    error = capsys.readouterr().err
    assert "must-not-be-echoed" not in error
    assert "not confirmed" in error and "before retrying" in error
