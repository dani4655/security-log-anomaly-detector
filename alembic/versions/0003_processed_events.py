"""Kafka dedupe table and consumer counters.

Revision ID: 0003_processed_events
Revises: 0002_patrol
Create Date: 2026-12-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_processed_events"
down_revision: str | None = "0002_patrol"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "processed_events",
        sa.Column("event_id", sa.String(length=64), primary_key=True),
        sa.Column(
            "ingested_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    op.create_table(
        "kafka_consumer_metrics",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("consumed", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("deduped", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("dlq", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("lag", sa.Integer(), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )


def downgrade() -> None:
    op.drop_table("kafka_consumer_metrics")
    op.drop_table("processed_events")
