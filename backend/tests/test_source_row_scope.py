import asyncio
from dataclasses import replace
from uuid import uuid4

import pytest

from backend.app.connectors.postgres_catalog import RelationName, SourceCatalogRejected
from backend.app.connectors.postgres_row_scope import (
    SourceRowScope,
    SourceRowScopeRejected,
    postgres_row_scoped_transaction,
    require_exact_uuid_policy,
)


def scope():
    return SourceRowScope(
        RelationName("ledger", "entries"), "reader", "tenant", "tenant_id", uuid4()
    )


@pytest.mark.parametrize("change", ["role", "policy", "column", "tenant", "relation"])
def test_invalid_scope_selection_never_uses_a_connection(change):
    selection = scope()
    selections = {
        "role": {"reader_role": "reader;select"},
        "policy": {"policy_name": "x" * 64},
        "column": {"tenant_column": "tenant-id"},
        "tenant": {"tenant_value": str(uuid4())},
        "relation": {"relation": RelationName("pg_catalog", "pg_class")},
    }

    async def run():
        with pytest.raises((SourceRowScopeRejected, SourceCatalogRejected)):
            async with postgres_row_scoped_transaction(
                None, replace(selection, **selections[change])
            ):
                pytest.fail("Invalid selection must not enter a source transaction")

    asyncio.run(run())


@pytest.mark.parametrize(
    "expression",
    [
        "true",
        None,
        "tenant_id IS NOT NULL",
        "(tenant_id = current_setting('tenant')::uuid)",
        "(tenant_id = '00000000-0000-0000-0000-000000000000'::uuid OR true)",
        "(tenant_id OPERATOR(other.=) '00000000-0000-0000-0000-000000000000'::uuid)",
    ],
)
def test_arbitrary_broadened_or_session_dependent_policy_expressions_are_not_inferred(expression):
    with pytest.raises(SourceRowScopeRejected):
        require_exact_uuid_policy(expression, "tenant_id", uuid4())
