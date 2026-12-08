"""Patrol routes, shifts, and a shift id on alerts.

Revision ID: 0002_patrol
Revises: 0001_initial
Create Date: 2026-01-06
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_patrol"
down_revision: str | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("patrol_shift_id", sa.Integer(), nullable=True))
    op.create_index("ix_alerts_patrol_shift_id", "alerts", ["patrol_shift_id"])

    op.create_table(
        "patrol_routes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("expected_interval_minutes", sa.Integer(), nullable=False),
        sa.Column("door_ids", sa.JSON(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    op.create_index("ix_patrol_routes_name", "patrol_routes", ["name"], unique=True)

    op.create_table(
        "patrol_shifts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("badge_id", sa.String(length=64), nullable=False),
        sa.Column("route_id", sa.Integer(), sa.ForeignKey("patrol_routes.id"), nullable=False),
        sa.Column("starts_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ends_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("coverage_pct", sa.Float(), nullable=True),
        sa.Column("completed_rounds", sa.Integer(), nullable=True),
        sa.Column("expected_rounds", sa.Integer(), nullable=True),
        sa.Column("max_gap_minutes", sa.Float(), nullable=True),
        sa.Column("average_round_minutes", sa.Float(), nullable=True),
        sa.Column("route_order_adherence", sa.Float(), nullable=True),
        sa.Column("sensitive_zone_coverage_pct", sa.Float(), nullable=True),
        sa.Column("score", sa.Float(), nullable=True),
        sa.Column("findings", sa.JSON(), nullable=False),
        sa.Column("analyzed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_patrol_shifts_badge_id", "patrol_shifts", ["badge_id"])
    op.create_index("ix_patrol_shifts_starts_at", "patrol_shifts", ["starts_at"])
    op.create_index("ix_patrol_shifts_score", "patrol_shifts", ["score"])
    op.create_index("ix_patrol_shifts_badge_start", "patrol_shifts", ["badge_id", "starts_at"])


def downgrade() -> None:
    op.drop_table("patrol_shifts")
    op.drop_table("patrol_routes")
    op.drop_index("ix_alerts_patrol_shift_id", table_name="alerts")
    op.drop_column("alerts", "patrol_shift_id")
