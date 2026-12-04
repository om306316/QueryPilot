import asyncio
import hashlib
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from backend.app.connectors.catalog_document import CatalogDocument, CatalogDocumentRejected
from backend.app.security.authorization import VerifiedIdentity
from backend.app.security.source_policy import SourceConflict, SourceScope
from backend.app.services.schema_catalog import SchemaCatalogService
from backend.app.services.source_grants import authorize_source_in_transaction


@pytest.mark.parametrize("revision", [-1, 20, True, "0", None])
def test_invalid_or_exhausted_revision_never_opens_a_transaction(revision) -> None:
    sessions = MagicMock()
    sessions.begin.side_effect = AssertionError("Unexpected transaction")
    with pytest.raises(SourceConflict):
        asyncio.run(
            SchemaCatalogService(sessions).publish(
                VerifiedIdentity(uuid4(), uuid4()),
                uuid4(),
                CatalogDocument(b"", ""),
                expected_fence=None,
                expected_revision=revision,
            )
        )
    sessions.begin.assert_not_called()


def test_noncanonical_document_never_reaches_the_store() -> None:
    sessions = MagicMock()
    payload = b'{"must-not-be-published":true}'
    with pytest.raises(CatalogDocumentRejected):
        asyncio.run(
            SchemaCatalogService(sessions).publish(
                VerifiedIdentity(uuid4(), uuid4()),
                uuid4(),
                CatalogDocument(payload, hashlib.sha256(payload).hexdigest()),
                expected_fence=None,
                expected_revision=0,
            )
        )
    sessions.begin.assert_not_called()


def test_shared_source_authorizer_requires_a_caller_owned_transaction() -> None:
    session = MagicMock()
    session.in_transaction.return_value = False
    with pytest.raises(RuntimeError, match="explicit transaction"):
        asyncio.run(
            authorize_source_in_transaction(
                session, VerifiedIdentity(uuid4(), uuid4()), uuid4(), SourceScope.CATALOG_READ
            )
        )
