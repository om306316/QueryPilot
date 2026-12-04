"""Explicit operator command for a new, isolated synthetic PostgreSQL database."""

import argparse
import os
import sys

import psycopg

from ai_engine.demo.commerce import DEFAULT_SEED, fixture_json
from ai_engine.demo.postgres import DemoInitializationDenied, initialize_demo


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    arguments = parser.parse_args()
    if (
        os.environ.get("QUERYPILOT_ENVIRONMENT") not in ("development", "test")
        or not os.environ.get("QUERYPILOT_DEMO_DATABASE_URL")
        or not 0 <= arguments.seed <= 2**32 - 1
    ):
        print(
            "Requires development/test environment, an explicit QUERYPILOT_DEMO_DATABASE_URL "
            "and an unsigned 32-bit seed. No control-database fallback is permitted.",
            file=sys.stderr,
        )
        return 2
    try:
        with psycopg.connect(
            os.environ["QUERYPILOT_DEMO_DATABASE_URL"],
            connect_timeout=5,
            application_name="querypilot-synthetic-seed",
        ) as connection:
            manifest = initialize_demo(connection, seed=arguments.seed)
    except DemoInitializationDenied as error:
        print(str(error), file=sys.stderr)
        return 1
    except psycopg.Error:
        print(
            "Synthetic database initialization was not confirmed; inspect the target "
            "before retrying. Connection details are not logged.",
            file=sys.stderr,
        )
        return 1
    print(fixture_json(manifest))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
