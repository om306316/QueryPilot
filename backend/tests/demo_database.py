import os
from collections.abc import Iterator
from contextlib import contextmanager
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo
from sqlalchemy.engine import make_url

DATABASE_URL = os.environ.get("QUERYPILOT_TEST_DATABASE_URL")


def demo_dsn(database: str | None = None) -> str:
    assert DATABASE_URL is not None
    url = make_url(DATABASE_URL).set(drivername="postgresql").render_as_string(hide_password=False)
    return make_conninfo(url, **({"dbname": database} if database is not None else {}))


@contextmanager
def demo_database(
    prefix: str = "querypilot_demo_",
) -> Iterator[psycopg.Connection[tuple[object, ...]]]:
    name = prefix + uuid4().hex
    with psycopg.connect(demo_dsn(), autocommit=True) as operator:
        operator.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        try:
            with psycopg.connect(demo_dsn(name), autocommit=True) as connection:
                yield connection
        finally:
            operator.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(name)))
