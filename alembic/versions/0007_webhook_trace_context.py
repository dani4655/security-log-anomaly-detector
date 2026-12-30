"""Store W3C trace context on webhook delivery rows.

Revision ID: 0007_webhook_trace_context
Revises: 0006_alert_webhooks
Create Date: 2026-12-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_webhook_trace_context"
down_revision: str | None = "0006_alert_webhooks"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "webhook_deliveries",
        sa.Column("traceparent", sa.String(length=55), nullable=True),
    )
    op.add_column(
        "webhook_deliveries",
        sa.Column("tracestate", sa.String(length=512), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("webhook_deliveries", "tracestate")
    op.drop_column("webhook_deliveries", "traceparent")
