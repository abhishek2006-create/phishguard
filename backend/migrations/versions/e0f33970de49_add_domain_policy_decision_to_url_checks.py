
"""add domain policy decision to url checks

Revision ID: e0f33970de49
Revises: 6ff431d4a2dc
Create Date: 2026-12-18 17:52:53.833050
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e0f33970de49"
down_revision: Union[str, Sequence[str], None] = "6ff431d4a2dc"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("url_checks") as batch_op:
        batch_op.add_column(
            sa.Column("domain_override", sa.JSON(), nullable=True)
        )
        batch_op.add_column(
            sa.Column(
                "policy_action",
                sa.String(length=20),
                nullable=False,
                server_default="assess",
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("url_checks") as batch_op:
        batch_op.drop_column("policy_action")
        batch_op.drop_column("domain_override")
