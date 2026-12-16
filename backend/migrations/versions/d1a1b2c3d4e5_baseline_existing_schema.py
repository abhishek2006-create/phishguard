"""Baseline the existing PhishGuard database schema.

Revision ID: d1a1b2c3d4e5
Revises:
Create Date: 2026-12-16

This migration creates the current schema on an empty database. For an
existing populated database, verify its schema and use ``alembic stamp head``;
do not run this upgrade against that database.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d1a1b2c3d4e5"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "url_checks",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("original_url", sa.String(length=2048), nullable=False),
        sa.Column("normalized_url", sa.String(length=2048), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("risk_level", sa.String(length=50), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("features", sa.JSON(), nullable=False),
        sa.Column("is_suspicious", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_url_checks_id", "url_checks", ["id"], unique=False)

    op.create_table(
        "url_reports",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("reason", sa.String(length=100), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_url_reports_id", "url_reports", ["id"], unique=False)


def downgrade() -> None:
    # This removes all rows in these tables. Downgrade only disposable databases.
    op.drop_index("ix_url_reports_id", table_name="url_reports")
    op.drop_table("url_reports")
    op.drop_index("ix_url_checks_id", table_name="url_checks")
    op.drop_table("url_checks")
