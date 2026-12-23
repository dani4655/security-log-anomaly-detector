"""Offline investigation evaluation on synthetic alerts.

Usage: ``python -m detector.investigation.evaluate``

The command builds a small synthetic badge log in a temporary SQLite file,
opens the resulting alerts, and scores the default template summarizer.
No network call and no API key are required. Printed rates are measured
on that run.
"""

from __future__ import annotations

import os
import statistics
import tempfile
import time
from pathlib import Path

from sqlalchemy.orm import Session

from detector.config import get_settings
from detector.db import Base, get_engine, reset_engine, session_scope
from detector.investigation.evidence import collect_alert_evidence
from detector.investigation.guardrails import cited_ids, validate_citations
from detector.investigation.schemas import InvestigationDraft, InvestigationResponse
from detector.investigation.service import investigate_alert, list_open_alerts
from detector.models import Alert
from detector.schemas import EventCreate
from detector.services.ingest import store_and_score

SYNTHETIC_EVENTS = [
    {
        "badge_id": "EMP-201",
        "person_type": "employee",
        "door_id": "HC-N1",
        "zone": "Office North",
        "zone_sensitivity": "low",
        "occurred_at": "2026-01-06T15:00:00Z",
        "result": "granted",
    },
    {
        "badge_id": "EMP-201",
        "person_type": "employee",
        "door_id": "HC-C1",
        "zone": "Isolation Suite",
        "zone_sensitivity": "critical",
        "occurred_at": "2026-01-21T08:14:00Z",
        "result": "granted",
    },
    {
        "badge_id": "EMP-202",
        "person_type": "employee",
        "door_id": "HC-H1",
        "zone": "Server Hall",
        "zone_sensitivity": "high",
        "occurred_at": "2026-01-21T08:20:00Z",
        "result": "granted",
    },
    {
        "badge_id": "EMP-203",
        "person_type": "contractor",
        "door_id": "HC-H2",
        "zone": "Records Cage",
        "zone_sensitivity": "high",
        "occurred_at": "2026-01-22T03:05:00Z",
        "result": "denied",
    },
    {
        "badge_id": "EMP-203",
        "person_type": "contractor",
        "door_id": "HC-H2",
        "zone": "Records Cage",
        "zone_sensitivity": "high",
        "occurred_at": "2026-01-22T03:06:00Z",
        "result": "denied",
    },
    {
        "badge_id": "EMP-203",
        "person_type": "contractor",
        "door_id": "HC-H2",
        "zone": "Records Cage",
        "zone_sensitivity": "high",
        "occurred_at": "2026-01-22T03:07:00Z",
        "result": "denied",
    },
    {
        "badge_id": "EMP-203",
        "person_type": "contractor",
        "door_id": "HC-H2",
        "zone": "Records Cage",
        "zone_sensitivity": "high",
        "occurred_at": "2026-01-22T03:08:00Z",
        "result": "denied",
    },
    {
        "badge_id": "EMP-203",
        "person_type": "contractor",
        "door_id": "HC-H2",
        "zone": "Records Cage",
        "zone_sensitivity": "high",
        "occurred_at": "2026-01-22T03:09:00Z",
        "result": "denied",
    },
]


def required_facts(alert: Alert, response: InvestigationResponse) -> bool:
    text = " ".join(
        [
            response.summary,
            response.severity_rationale,
            *response.suggested_next_checks,
            *(reference.claim for reference in response.evidence_references),
        ]
    )
    checks = [
        str(alert.id) in text,
        alert.severity in text,
        alert.badge_id in text,
        alert.zone in text,
        f"{alert.score:.2f}" in text,
        any(detector in text for detector in (alert.detectors or [])),
        any(f"evd:event:{event_id}" in text for event_id in (alert.event_ids or [])),
        f"evd:baseline:{alert.badge_id}" in text,
    ]
    return all(checks)


def citations_valid(session: Session, response: InvestigationResponse) -> bool:
    bundle = collect_alert_evidence(session, response.alert_id)
    if bundle is None:
        return False
    draft = InvestigationDraft(
        summary=response.summary,
        evidence_references=response.evidence_references,
        severity_rationale=response.severity_rationale,
        suggested_next_checks=response.suggested_next_checks,
    )
    try:
        validate_citations(draft, bundle)
    except ValueError:
        return False
    return cited_ids(draft) <= bundle.ids()


def run_evaluation(session: Session) -> dict[str, float | int]:
    events = [EventCreate.model_validate(item) for item in SYNTHETIC_EVENTS]
    store_and_score(session, events, source="eval")
    session.flush()
    alerts = list_open_alerts(session, limit=200)
    if not alerts:
        raise RuntimeError("Synthetic evaluation produced no open alerts")
    citation_hits = 0
    coverage_hits = 0
    fallbacks = 0
    latencies: list[float] = []
    for summary in alerts:
        started = time.perf_counter()
        response = investigate_alert(session, summary.id)
        latencies.append((time.perf_counter() - started) * 1000)
        alert = session.get(Alert, summary.id)
        if alert is None:
            raise RuntimeError(f"Alert {summary.id} disappeared during evaluation")
        citation_hits += int(citations_valid(session, response))
        coverage_hits += int(required_facts(alert, response))
        fallbacks += int(response.provider.used_fallback)
    count = len(alerts)
    return {
        "alerts": count,
        "citation_validity_rate": citation_hits / count,
        "required_fact_coverage_rate": coverage_hits / count,
        "fallback_rate": fallbacks / count,
        "latency_ms_mean": statistics.fmean(latencies),
        "latency_ms_p50": statistics.median(latencies),
        "latency_ms_max": max(latencies),
    }


def format_metrics(metrics: dict[str, float | int]) -> str:
    return "\n".join(
        [
            f"alerts={metrics['alerts']}",
            f"citation_validity_rate={metrics['citation_validity_rate']:.4f}",
            f"required_fact_coverage_rate={metrics['required_fact_coverage_rate']:.4f}",
            f"fallback_rate={metrics['fallback_rate']:.4f}",
            f"latency_ms_mean={metrics['latency_ms_mean']:.3f}",
            f"latency_ms_p50={metrics['latency_ms_p50']:.3f}",
            f"latency_ms_max={metrics['latency_ms_max']:.3f}",
        ]
    )


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        database = Path(tmp) / "investigation-eval.db"
        os.environ["DATABASE_URL"] = "sqlite+pysqlite:///" + database.as_posix()
        os.environ["API_KEY"] = "eval-key"
        os.environ["SEED_ON_STARTUP"] = "false"
        os.environ["MODEL_PATH"] = str(Path(tmp) / "model.joblib")
        os.environ["INVESTIGATION_PROVIDER"] = "template"
        get_settings.cache_clear()
        reset_engine()
        engine = get_engine()
        Base.metadata.create_all(bind=engine)
        try:
            with session_scope() as session:
                metrics = run_evaluation(session)
            print(format_metrics(metrics))
        finally:
            reset_engine()
            get_settings.cache_clear()


if __name__ == "__main__":
    main()
