"""Offline investigation evaluation stays on synthetic data and prints rates."""

from detector.investigation.evaluate import format_metrics, run_evaluation


def test_offline_evaluation_reports_perfect_template_rates(client, auth_headers):
    del client, auth_headers
    from detector.db import session_scope

    with session_scope() as session:
        metrics = run_evaluation(session)
    assert metrics["alerts"] >= 1
    assert metrics["citation_validity_rate"] == 1.0
    assert metrics["required_fact_coverage_rate"] == 1.0
    assert metrics["fallback_rate"] == 0.0
    assert metrics["latency_ms_mean"] >= 0
    printed = format_metrics(metrics)
    assert "citation_validity_rate=" in printed
    assert "required_fact_coverage_rate=" in printed
    assert "fallback_rate=" in printed
    assert "latency_ms_mean=" in printed
