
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

EXISTING_SCHEMA_REVISION = "e6f7a8b9c0d1"
HEAD_REVISION = "e0f33970de49"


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


def get_version(connection):
    return connection.exec_driver_sql(
        "SELECT version_num FROM alembic_version"
    ).scalar_one()


def test_fresh_database_upgrade_matches_model_metadata(tmp_path):
    database_path = tmp_path / "fresh.sqlite3"
    config = migration_config(database_path)

    command.upgrade(config, "head")

    engine = create_engine(f"sqlite:///{database_path.as_posix()}")
    try:
        inspector = inspect(engine)

        assert inspector.get_table_names() == [
    "alembic_version",
    "domain_rules",
    "url_checks",
    "url_reports",
]

        assert "ml_result" in {
            column["name"]
            for column in inspector.get_columns("url_checks")
        }

        with engine.connect() as connection:
            differences = compare_metadata(
                MigrationContext.configure(connection),
                Base.metadata,
            )

            assert differences == []
            assert get_version(connection) == HEAD_REVISION
            assert sqlite_counts(connection) == {
                "url_checks": 0,
                "url_reports": 0,
                "domain_rules": 0,
            }
    finally:
        engine.dispose()



def test_existing_database_can_be_stamped_then_upgraded_without_data_loss(
    tmp_path,
):
    original_path = BACKEND_DIR / "phishguard.db"
    copied_path = tmp_path / "existing-copy.sqlite3"

    original_uri = (
        f"file:{quote(original_path.as_posix(), safe='/:')}?mode=ro"
    )

    # Copy the real database into a disposable test database.
    with sqlite3.connect(original_uri, uri=True) as source:
        with sqlite3.connect(copied_path) as destination:
            source.backup(destination)

    # Reconstruct the schema that existed at e6f7a8b9c0d1.
    # Only the disposable copy is modified.
    with sqlite3.connect(copied_path) as copied:
        copied.execute("DROP TABLE IF EXISTS domain_rules")
        copied.execute("DROP TABLE IF EXISTS alembic_version")

        copied.execute(
            "ALTER TABLE url_checks DROP COLUMN policy_action"
        )
        copied.execute(
            "ALTER TABLE url_checks DROP COLUMN domain_override"
        )

        # Capture the old schema and record counts after reconstruction.
        before_tables = [
            row[0]
            for row in copied.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' "
                "AND name != 'alembic_version' "
                "ORDER BY name"
            )
        ]

        before_counts = {
            table: copied.execute(
                f'SELECT count(*) FROM "{table}"'
            ).fetchone()[0]
            for table in before_tables
        }

        before_schema = [
            (
                table,
                copied.execute(
                    "SELECT sql FROM sqlite_master "
                    "WHERE type='table' AND name=?",
                    (table,),
                ).fetchone()[0],
                copied.execute(
                    f'PRAGMA table_info("{table}")'
                ).fetchall(),
                copied.execute(
                    f'PRAGMA index_list("{table}")'
                ).fetchall(),
            )
            for table in before_tables
        ]

    config = migration_config(copied_path)

    # Stamp the reconstructed existing schema at its correct revision.
    command.stamp(config, EXISTING_SCHEMA_REVISION)

    with sqlite3.connect(copied_path) as copied:
        stamped_revision = copied.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchone()[0]

        stamped_tables = [
            row[0]
            for row in copied.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' "
                "AND name != 'alembic_version' "
                "ORDER BY name"
            )
        ]

        stamped_counts = {
            table: copied.execute(
                f'SELECT count(*) FROM "{table}"'
            ).fetchone()[0]
            for table in stamped_tables
        }

        stamped_schema = [
            (
                table,
                copied.execute(
                    "SELECT sql FROM sqlite_master "
                    "WHERE type='table' AND name=?",
                    (table,),
                ).fetchone()[0],
                copied.execute(
                    f'PRAGMA table_info("{table}")'
                ).fetchall(),
                copied.execute(
                    f'PRAGMA index_list("{table}")'
                ).fetchall(),
            )
            for table in stamped_tables
        ]

        assert stamped_revision == EXISTING_SCHEMA_REVISION
        assert stamped_tables == before_tables
        assert stamped_counts == before_counts
        assert stamped_schema == before_schema

    # Apply both migrations after the existing-schema baseline.
    command.upgrade(config, "head")

    engine = create_engine(f"sqlite:///{copied_path.as_posix()}")
    try:
        inspector = inspect(engine)

        url_check_columns = {
            column["name"]
            for column in inspector.get_columns("url_checks")
        }

        assert "ml_result" in url_check_columns
        assert "domain_override" in url_check_columns
        assert "policy_action" in url_check_columns

        with engine.connect() as connection:
            assert get_version(connection) == HEAD_REVISION

            after_counts = sqlite_counts(connection)

            # Existing scan and report records must remain unchanged.
            for table, count in before_counts.items():
                assert after_counts[table] == count

            # The newly created domain rules table must start empty.
            assert after_counts["domain_rules"] == 0

            # The upgraded schema must match current SQLAlchemy metadata.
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

    database_uri = (
        f"file:{quote(database_path.as_posix(), safe='/:')}?mode=ro"
    )

    with sqlite3.connect(database_uri, uri=True) as connection:
        tables = [
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%'"
            )
        ]

        assert tables == ["alembic_version"]

        assert connection.execute(
            "SELECT count(*) FROM alembic_version"
        ).fetchone()[0] == 0
