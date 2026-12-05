import sqlite3
from contextlib import closing

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from backend.app.core.config import Settings
from backend.app.main import create_app
from backend.app.services.showcase import (
    PROMPTS,
    DemoQuestion,
    _database,
    _query,
    analyze,
    catalog,
)
from backend.app.showcase import app


def test_captured_decline_is_executed_and_region_totals_reconcile():
    result = analyze(DemoQuestion(question=PROMPTS[0]))
    monthly, regions = result.queries
    assert monthly.rows == [
        {"month": "2026-02", "value_cents": 1000000},
        {"month": "2026-03", "value_cents": 850000},
    ]
    assert "-15.00%" in result.answer and "Latin America" in result.answer
    assert regions.rows[0] == {
        "region": "Latin America",
        "previous_cents": 250000,
        "current_cents": 100000,
    }
    assert sum(row["current_cents"] for row in regions.rows) == 850000
    assert sum(row["previous_cents"] for row in regions.rows) == 1000000
    with closing(_database()) as connection:
        for query in result.queries:
            replay = _query(connection, query.label, query.sql, query.parameters)
            assert replay.rows == query.rows and replay.columns == query.columns


@pytest.mark.parametrize(
    "question",
    [
        "Compare net revenue",
        "Compare net  revenue",
        "compare NET\nrevenue?",
    ],
)
def test_net_definition_is_distinct_and_explicit_phrase_overrides_default(question):
    result = analyze(DemoQuestion(question=question, metric="captured"))
    assert result.metric == "net"
    assert result.queries[0].rows == [
        {"month": "2026-02", "value_cents": 992000},
        {"month": "2026-03", "value_cents": 838000},
    ]
    assert "-15.52%" in result.answer
    assert "-15.00%" not in result.answer


@pytest.mark.parametrize("prompt", PROMPTS)
def test_suggested_questions_have_executed_bounded_chart_evidence(prompt):
    result = analyze(DemoQuestion(question=prompt))
    assert result.status == "answered"
    assert result.chart is not None
    assert result.chart.x in result.queries[0].columns
    assert result.chart.y in result.queries[0].columns
    with closing(_database()) as connection:
        for query in result.queries:
            assert 0 < len(query.rows) <= 24
            assert _query(connection, query.label, query.sql, query.parameters).rows == query.rows
    if "monthly" in prompt or "refunded" in prompt:
        assert len(result.queries[0].rows) == 15
    if "refunded" in prompt:
        assert result.queries[0].rows[-2:] == [
            {"month": "2026-02", "value_cents": 8000},
            {"month": "2026-03", "value_cents": 12000},
        ]


@pytest.mark.parametrize(
    "question",
    [
        "Revenue yesterday",
        "Revenue in Europe",
        "Compare revenue in 2024",
        "Show customer emails",
        "Forecast revenue",
        "Revenue by product",
        "Revenue in January 2026",
        "Net and captured revenue",
        "SELECT * FROM commerce.payments; DROP TABLE commerce.payments",
        "Monthly revenue where amount > 500",
    ],
)
def test_unsupported_questions_clarify_without_executing(question, monkeypatch):
    def forbidden():
        raise AssertionError("Unsupported question must not open an execution database")

    monkeypatch.setattr("backend.app.services.showcase._database", forbidden)
    result = analyze(DemoQuestion(question=question))
    assert result.status == "needs_clarification"
    assert result.queries == [] and result.chart is None


def test_showcase_catalog_is_synthetic_and_read_only():
    metadata = catalog()
    assert metadata.customers == 300
    assert metadata.captured_revenue_cents == 850000
    assert metadata.net_revenue_cents == 838000
    assert "email" not in metadata.tables["customers"]
    with closing(_database()) as connection:
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            connection.execute("DELETE FROM commerce.payments")
        with pytest.raises(ValueError, match="Unsupported"):
            _query(connection, "Write", "DELETE FROM commerce.payments", {})
        with pytest.raises(sqlite3.DatabaseError):
            _query(connection, "File access", "SELECT load_extension('unavailable')", {})


def test_standalone_http_requires_no_platform_dependencies_and_rejects_sql_inputs():
    with TestClient(app) as client:
        metadata = client.get("/api/v1/demo/catalog")
        assert metadata.status_code == 200
        assert metadata.headers["Cache-Control"] == "no-store"
        response = client.post("/api/v1/demo/analyze", json={"question": PROMPTS[0]})
        assert response.status_code == 200
        assert response.json()["data"]["status"] == "answered"
        assert response.json()["meta"]["request_id"] == response.headers["X-Request-ID"]
        invalid = client.post(
            "/api/v1/demo/analyze",
            json={
                "question": PROMPTS[0],
                "sql": "a private input must not be echoed",
            },
        )
        assert invalid.status_code == 422
        assert "private input" not in invalid.text
        assert client.get("/api/v1/auth/me").status_code == 404
        assert client.get("/health/ready").status_code == 404


def test_platform_showcase_is_default_off_and_rejected_in_production():
    fields = {
        "_env_file": None,
        "database_url": SecretStr("postgresql+asyncpg://localhost/demo"),
        "broker_url": SecretStr("redis://localhost/0"),
    }
    disabled = create_app(Settings(**fields))
    assert "/api/v1/demo/analyze" not in disabled.openapi()["paths"]
    enabled = create_app(Settings(**fields, showcase_enabled=True))
    assert "/api/v1/demo/analyze" in enabled.openapi()["paths"]
    with pytest.raises(ValidationError, match="development-only"):
        Settings(**fields, environment="production", showcase_enabled=True)
