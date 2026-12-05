import asyncio
from dataclasses import replace
from uuid import uuid4

import pytest

from ai_engine.sql.admission import AuthorizedRelation, Binding, SQLRejected, admit_postgres
from backend.app.connectors.postgres_estimates import (
    estimate_postgres_query,
    require_exact_admission,
)


def admitted():
    relation = AuthorizedRelation(uuid4(), "commerce", "orders", frozenset({"region"}))
    return relation, admit_postgres(
        "SELECT COUNT(*) FROM commerce.orders WHERE region=%(region)s",
        relation,
        (Binding("region", "' OR 1=1--"),),
    )


@pytest.mark.parametrize("change", ["sql", "hash", "catalog", "columns", "limit", "status"])
def test_changed_admission_is_denied_before_any_connection_access(change):
    relation, admission = admitted()
    values = {
        "sql": {"sql": admission.sql + "; DELETE FROM commerce.orders"},
        "hash": {"sql_sha256": "0" * 64},
        "catalog": {"schema_version_id": uuid4()},
        "columns": {"resolved_columns": ()},
        "limit": {"row_limit": 1},
        "status": {"status": "approved"},
    }
    altered = replace(admission, **values[change])
    with pytest.raises(SQLRejected):
        asyncio.run(estimate_postgres_query(None, altered, relation))


def test_admission_cannot_be_estimated_against_another_query_projection():
    relation, admission = admitted()
    with pytest.raises(SQLRejected):
        require_exact_admission(admission, replace(relation, columns=frozenset({"order_id"})))
