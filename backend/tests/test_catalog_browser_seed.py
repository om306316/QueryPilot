import asyncio
from unittest.mock import AsyncMock, patch

import pytest

from backend.tests.test_foundation import settings
from infrastructure.scripts.seed_catalog_browser import seed


@pytest.mark.parametrize(
    "environment,confirm", [("development", True), ("production", True), ("test", False)]
)
def test_browser_fixture_requires_test_mode_and_explicit_disposable_confirmation(
    environment, confirm
) -> None:
    async def run() -> None:
        with patch("infrastructure.scripts.seed_catalog_browser.LocalAuthService") as auth:
            with pytest.raises(RuntimeError, match="disposable test database"):
                await seed(
                    settings(environment=environment), AsyncMock(), confirm_disposable=confirm
                )
            auth.assert_not_called()

    asyncio.run(run())
