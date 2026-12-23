"""Read-only MCP tools reuse the investigation service layer."""

from __future__ import annotations

import asyncio

from mcp import Client

from detector.investigation.mcp_server import WRITE_TOOL_MARKERS, mcp


def _event(**overrides) -> dict:
    body = {
        "badge_id": "EMP-140",
        "person_type": "employee",
        "door_id": "HC-C1",
        "zone": "Isolation Suite",
        "zone_sensitivity": "critical",
        "occurred_at": "2026-01-21T08:14:00Z",
        "result": "granted",
    }
    body.update(overrides)
    return body


def _seed_alert(client, auth_headers) -> dict:
    created = client.post("/events", json=_event(), headers=auth_headers)
    assert created.status_code == 201
    page = client.get("/alerts", headers=auth_headers)
    assert page.json()["total"] == 1
    return page.json()["items"][0]


def _run(coro):
    return asyncio.run(coro)


async def _list_tools():
    async with Client(mcp, raise_exceptions=True) as client:
        return await client.list_tools()


async def _call(name: str, arguments: dict):
    async with Client(mcp, raise_exceptions=True) as client:
        return await client.call_tool(name, arguments)


def test_mcp_exposes_only_read_only_tools():
    listed = _run(_list_tools())
    names = [tool.name for tool in listed.tools]
    assert names == ["list_open_alerts", "get_alert_evidence", "get_person_baseline"]
    for tool in listed.tools:
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
        lowered = tool.name.lower()
        assert not any(marker in lowered for marker in WRITE_TOOL_MARKERS)


def test_list_open_alerts_tool(client, auth_headers):
    alert = _seed_alert(client, auth_headers)
    result = _run(_call("list_open_alerts", {"limit": 10}))
    assert result.is_error is False
    items = result.structured_content["items"]
    assert len(items) == 1
    assert items[0]["id"] == alert["id"]
    assert items[0]["badge_id"] == "EMP-140"
    assert items[0]["status"] == "open"


def test_get_alert_evidence_tool(client, auth_headers):
    alert = _seed_alert(client, auth_headers)
    result = _run(_call("get_alert_evidence", {"alert_id": alert["id"]}))
    assert result.is_error is False
    bundle = result.structured_content
    assert bundle["alert_id"] == alert["id"]
    kinds = {item["kind"] for item in bundle["items"]}
    assert {"alert", "event", "rule", "model", "baseline", "feedback"} <= kinds
    ids = [item["evidence_id"] for item in bundle["items"]]
    assert ids
    assert all(evidence_id.startswith("evd:") for evidence_id in ids)


def test_get_person_baseline_tool(client, auth_headers):
    _seed_alert(client, auth_headers)
    result = _run(_call("get_person_baseline", {"badge_id": "EMP-140"}))
    assert result.is_error is False
    baseline = result.structured_content
    assert baseline["badge_id"] == "EMP-140"
    assert baseline["event_count"] == 1
    assert baseline["open_alert_count"] == 1


def test_mcp_missing_records_are_tool_errors(client, auth_headers):
    del client, auth_headers
    missing_alert = _run(_call("get_alert_evidence", {"alert_id": 9999}))
    missing_badge = _run(_call("get_person_baseline", {"badge_id": "EMP-404"}))
    assert missing_alert.is_error is True
    assert missing_badge.is_error is True
    assert "Alert not found" in missing_alert.content[0].text
    assert "Badge not found" in missing_badge.content[0].text


def test_mcp_tools_do_not_mutate_alert_status(client, auth_headers):
    alert = _seed_alert(client, auth_headers)
    before = client.get(f"/alerts/{alert['id']}", headers=auth_headers).json()
    _run(_call("list_open_alerts", {}))
    _run(_call("get_alert_evidence", {"alert_id": alert["id"]}))
    _run(_call("get_person_baseline", {"badge_id": "EMP-140"}))
    after = client.get(f"/alerts/{alert['id']}", headers=auth_headers).json()
    assert after["status"] == before["status"] == "open"
    assert after["updated_at"] == before["updated_at"]
    assert after["note"] == before["note"]
