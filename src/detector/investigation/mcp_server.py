"""Read-only MCP server over the investigation service layer.

Tools only read stored alerts, evidence, and badge baselines. There are no
write or mutation tools. Run with:

    python -m detector.investigation.mcp_server
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from detector.db import get_session_factory
from detector.investigation.schemas import EvidenceBundle, OpenAlertSummary, PersonBaseline
from detector.investigation.service import (
    AlertNotFoundError,
    PersonNotFoundError,
)
from detector.investigation.service import get_alert_evidence as load_alert_evidence
from detector.investigation.service import get_person_baseline as load_person_baseline
from detector.investigation.service import list_open_alerts as load_open_alerts

READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=False)
WRITE_TOOL_MARKERS = (
    "create",
    "update",
    "delete",
    "patch",
    "write",
    "ack",
    "acknowledge",
    "mutate",
    "insert",
    "drop",
)

mcp = MCPServer(
    "security-log-anomaly-detector",
    instructions=(
        "Read-only tools for synthetic badge-log alerts. "
        "Call list_open_alerts, then get_alert_evidence or get_person_baseline. "
        "These tools never change alert status or stored rows."
    ),
)


class OpenAlertPage(BaseModel):
    items: list[OpenAlertSummary]


@contextmanager
def read_session() -> Iterator[Session]:
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.rollback()
        session.close()


@mcp.tool(name="list_open_alerts", annotations=READ_ONLY)
def list_open_alerts(
    limit: Annotated[int, Field(ge=1, le=200, description="Maximum open alerts to return.")] = 50,
) -> OpenAlertPage:
    """List open, unsuppressed alerts. Does not change any stored row."""

    with read_session() as session:
        return OpenAlertPage(items=load_open_alerts(session, limit=limit))


@mcp.tool(name="get_alert_evidence", annotations=READ_ONLY)
def get_alert_evidence(
    alert_id: Annotated[int, Field(ge=1, description="Stored alert id.")],
) -> EvidenceBundle:
    """Return the evidence bundle for one alert, including stable evidence ids."""

    with read_session() as session:
        try:
            return load_alert_evidence(session, alert_id)
        except AlertNotFoundError as exc:
            raise ToolError("Alert not found") from exc


@mcp.tool(name="get_person_baseline", annotations=READ_ONLY)
def get_person_baseline(
    badge_id: Annotated[str, Field(min_length=1, max_length=64, description="Synthetic badge id.")],
) -> PersonBaseline:
    """Return the stored activity baseline for one badge."""

    with read_session() as session:
        try:
            return load_person_baseline(session, badge_id)
        except PersonNotFoundError as exc:
            raise ToolError("Badge not found") from exc


def registered_tool_names() -> list[str]:
    return ["list_open_alerts", "get_alert_evidence", "get_person_baseline"]


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
