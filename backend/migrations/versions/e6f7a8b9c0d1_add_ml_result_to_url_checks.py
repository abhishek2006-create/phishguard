
"""Add ML prediction result to URL checks.

Revision ID: e6f7a8b9c0d1
Revises: d1a1b2c3d4e5
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e6f7a8b9c0d1"
down_revision: Union[str, Sequence[str], None] = "d1a1b2c3d4e5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "url_checks",
        sa.Column("ml_result", sa.JSON(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("url_checks", "ml_result")
