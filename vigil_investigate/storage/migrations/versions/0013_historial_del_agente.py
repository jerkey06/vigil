"""Historial de la conversación con el agente, uno por caso (H6-17).

Revision ID: 0013
Revises: 0012
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "chat_history",
        sa.Column("investigation_id", sa.String(length=32), nullable=False),
        sa.Column("analyst", sa.String(length=128), nullable=False),
        sa.Column(
            "data_policy",
            sa.Enum(
                "local",
                "remote_pseudonymized",
                "remote",
                name="data_policy",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("turns", JSONB, nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["investigation.id"],
            name=op.f("fk_chat_history_investigation_id_investigation"),
        ),
        sa.PrimaryKeyConstraint("investigation_id", name=op.f("pk_chat_history")),
    )
    op.execute("GRANT SELECT, INSERT, UPDATE ON chat_history TO vigil_app")


def downgrade() -> None:
    op.drop_table("chat_history")
