import sqlite3
from pathlib import Path
from urllib.parse import quote

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.autogenerate import compare_metadata
from sqlalchemy import create_engine, inspect

from app.database.connection import Base
from app.database import models  # noqa: F401 - register mapped tables.


BACKEND_DIR = Path(__file__).resolve().parents[1]
ALEMBIC_INI = BACKEND_DIR / "alembic.ini"
BASELINE_REVISION = "d1a1b2c3d4e5"


def migration_config(database_path: Path) -> Config:
    config = Config(str(ALEMBIC_INI))
    database_url = f"sqlite:///{database_path.resolve().as_posix()}"
    config.set_main_option("sqlalchemy.url", database_url)
    return config


def sqlite_user_tables(connection):
    execute = getattr(connection, "exec_driver_sql", connection.execute)
    return [
        row[0]
        for row in execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table' AND name NOT LIKE 'sqlite_%' "
            "AND name != 'alembic_version' ORDER BY name"
        )
    ]


def sqlite_counts(connection):
    execute = getattr(connection, "exec_driver_sql", connection.execute)
    return {
        table: execute(f'SELECT count(*) FROM "{table}"').fetchone()[0]
        for table in sqlite_user_tables(connection)
    }


def test_fresh_database_upgrade_matches_model_metadata(tmp_path):
    database_path = tmp_path / "fresh.sqlite3"
    config = migration_config(database_path)

    command.upgrade(config, "head")

    engine = create_engine(f"sqlite:///{database_path.as_posix()}")
    try:
        inspector = inspect(engine)
        assert inspector.get_table_names() == [
            "alembic_version",
            "url_checks",
            "url_reports",
        ]
        with engine.connect() as connection:
            differences = compare_metadata(
                MigrationContext.configure(connection),
                Base.metadata,
            )
            assert differences == []
            assert connection.exec_driver_sql(
                "SELECT version_num FROM alembic_version"
            ).scalar_one() == BASELINE_REVISION
            assert sqlite_counts(connection) == {"url_checks": 0, "url_reports": 0}
    finally:
        engine.dispose()


def test_existing_database_copy_can_be_stamped_without_changing_data(tmp_path):
    original_path = BACKEND_DIR / "phishguard.db"
    copied_path = tmp_path / "existing-copy.sqlite3"

    original_uri = f"file:{quote(original_path.as_posix(), safe='/:')}?mode=ro"
    with sqlite3.connect(original_uri, uri=True) as source:
        before_tables = [row[0] for row in source.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' AND name != 'alembic_version' "
            "ORDER BY name"
        )]
        before_counts = {
            table: source.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0]
            for table in before_tables
        }
        before_schema = [
            (
                table,
                source.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
                    (table,),
                ).fetchone()[0],
                source.execute(f'PRAGMA table_info("{table}")').fetchall(),
                source.execute(f'PRAGMA index_list("{table}")').fetchall(),
            )
            for table in before_tables
        ]
        with sqlite3.connect(copied_path) as destination:
            source.backup(destination)
    # Simulate the pre-baseline existing database on the disposable copy.
    with sqlite3.connect(copied_path) as copied_for_setup:
        copied_for_setup.execute("DROP TABLE IF EXISTS alembic_version")

    command.stamp(migration_config(copied_path), "head")

    copied_uri = f"file:{quote(copied_path.as_posix(), safe='/:')}?mode=ro"
    with sqlite3.connect(copied_uri, uri=True) as copied:
        after_tables = [row[0] for row in copied.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' AND name != 'alembic_version' "
            "ORDER BY name"
        )]
        user_tables = [table for table in after_tables if table != "alembic_version"]
        after_counts = {
            table: copied.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0]
            for table in user_tables
        }
        after_schema = [
            (
                table,
                copied.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
                    (table,),
                ).fetchone()[0],
                copied.execute(f'PRAGMA table_info("{table}")').fetchall(),
                copied.execute(f'PRAGMA index_list("{table}")').fetchall(),
            )
            for table in user_tables
        ]
        stamped_revision = copied.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchone()[0]

    assert user_tables == before_tables
    assert after_counts == before_counts
    assert after_schema == before_schema
    assert stamped_revision == BASELINE_REVISION

    engine = create_engine(f"sqlite:///{copied_path.as_posix()}")
    try:
        with engine.connect() as connection:
            assert compare_metadata(
                MigrationContext.configure(connection),
                Base.metadata,
            ) == []
    finally:
        engine.dispose()


def test_downgrade_removes_schema_only_from_disposable_database(tmp_path):
    database_path = tmp_path / "disposable.sqlite3"
    config = migration_config(database_path)
    command.upgrade(config, "head")

    command.downgrade(config, "base")

    database_uri = f"file:{quote(database_path.as_posix(), safe='/:')}?mode=ro"
    with sqlite3.connect(database_uri, uri=True) as connection:
        tables = [row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%'"
        )]
    # Alembic retains its empty version table after returning to base.
    assert tables == ["alembic_version"]
    with sqlite3.connect(database_uri, uri=True) as connection:
        assert connection.execute(
            "SELECT count(*) FROM alembic_version"
        ).fetchone()[0] == 0
