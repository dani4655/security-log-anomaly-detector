"""False-positive reasons, suppression rules, and model version history.

Revision ID: 0004_feedback
Revises: 0003_processed_events
Create Date: 2026-12-13
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_feedback"
down_revision: str | None = "0003_processed_events"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("feedback_reason", sa.String(length=32), nullable=True))
    op.add_column(
        "alerts",
        sa.Column("suppressed", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_index("ix_alerts_suppressed", "alerts", ["suppressed"])

    op.create_table(
        "suppressions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("badge_id", sa.String(length=64), nullable=True),
        sa.Column("door_id", sa.String(length=32), nullable=True),
        sa.Column("zone", sa.String(length=64), nullable=True),
        sa.Column("starts_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ends_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.CheckConstraint(
            "(badge_id IS NOT NULL AND door_id IS NULL AND zone IS NULL) OR "
            "(badge_id IS NULL AND door_id IS NOT NULL AND zone IS NULL) OR "
            "(badge_id IS NULL AND door_id IS NULL AND zone IS NOT NULL)",
            name="ck_suppressions_one_scope",
        ),
    )
    op.create_index("ix_suppressions_badge_id", "suppressions", ["badge_id"])
    op.create_index("ix_suppressions_expires_at", "suppressions", ["expires_at"])

    op.create_table(
        "model_versions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("trained_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("holdout_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("holdout_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("parameters", sa.JSON(), nullable=False),
        sa.Column("metrics", sa.JSON(), nullable=False),
        sa.Column("training_events", sa.Integer(), nullable=False),
        sa.Column("excluded_event_count", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    op.create_index("ix_model_versions_trained_at", "model_versions", ["trained_at"])


def downgrade() -> None:
    op.drop_index("ix_model_versions_trained_at", table_name="model_versions")
    op.drop_table("model_versions")
    op.drop_index("ix_suppressions_expires_at", table_name="suppressions")
    op.drop_index("ix_suppressions_badge_id", table_name="suppressions")
    op.drop_table("suppressions")
    op.drop_index("ix_alerts_suppressed", table_name="alerts")
    op.drop_column("alerts", "suppressed")
    op.drop_column("alerts", "feedback_reason")
