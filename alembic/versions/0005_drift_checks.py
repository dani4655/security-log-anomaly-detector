"""PSI drift checks for the active model window.

Revision ID: 0005_drift_checks
Revises: 0004_feedback
Create Date: 2026-12-15
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_drift_checks"
down_revision: str | None = "0004_feedback"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "drift_checks",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("model_version_id", sa.Integer(), nullable=True),
        sa.Column("feature", sa.String(length=64), nullable=False),
        sa.Column("psi", sa.Float(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("reference_samples", sa.Integer(), nullable=False),
        sa.Column("recent_samples", sa.Integer(), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=True),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("recent_start", sa.DateTime(timezone=True), nullable=True),
        sa.Column("recent_end", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["model_version_id"], ["model_versions.id"]),
    )
    op.create_index("ix_drift_checks_checked_at", "drift_checks", ["checked_at"])
    op.create_index("ix_drift_checks_feature", "drift_checks", ["feature"])


def downgrade() -> None:
    op.drop_index("ix_drift_checks_feature", table_name="drift_checks")
    op.drop_index("ix_drift_checks_checked_at", table_name="drift_checks")
    op.drop_table("drift_checks")
