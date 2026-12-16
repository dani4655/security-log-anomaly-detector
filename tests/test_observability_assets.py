"""Prometheus rules, the Grafana dashboard, and the local compose file."""

import json
from pathlib import Path

from detector.services.drift import DRIFT_THRESHOLD

ROOT = Path(__file__).resolve().parents[1]


def test_prometheus_rules_name_the_five_alerts():
    text = (ROOT / "observability/prometheus/alerts.yml").read_text()
    for name in (
        "DetectorDrift",
        "AlertStorm",
        "ConsumerLagHigh",
        "DLQGrowing",
        "HighScoringLatency",
    ):
        assert f"alert: {name}" in text
    assert "max by (feature) (detector_feature_psi) > 0.25" in text
    assert f"> {DRIFT_THRESHOLD}" in text
    assert "for: 15m" in text
    assert "sum(increase(detector_alerts_raised_total[5m])) > 20" in text
    assert "detector_kafka_consumer_lag > 1000" in text
    assert "delta(detector_kafka_dlq[15m]) > 0" in text
    assert "detector_scoring_duration_seconds_bucket[5m]" in text
    assert "> 2" in text


def test_grafana_dashboard_is_provisioned_against_prometheus():
    dashboard = json.loads((ROOT / "observability/grafana/dashboards/detector.json").read_text())
    datasource = (
        ROOT / "observability/grafana/provisioning/datasources/datasource.yml"
    ).read_text()
    provider = (ROOT / "observability/grafana/provisioning/dashboards/dashboards.yml").read_text()
    assert dashboard["uid"] == "detector-observability"
    assert dashboard["title"] == "Detector observability"
    assert "uid: prometheus" in datasource
    assert "url: http://prometheus:9090" in datasource
    assert "/var/lib/grafana/dashboards" in provider
    expressions = [target["expr"] for panel in dashboard["panels"] for target in panel["targets"]]
    for snippet in (
        "detector_http_requests_total",
        "detector_http_request_duration_seconds_bucket",
        "detector_events_ingested_total",
        "detector_alerts_raised_total",
        "detector_scoring_duration_seconds_bucket",
        "detector_kafka_consumed",
        "detector_kafka_deduped",
        "detector_kafka_dlq",
        "detector_kafka_consumer_lag",
        "detector_active_model_version",
        "detector_feature_psi",
    ):
        assert any(snippet in expr for expr in expressions)
    assert all(panel["datasource"]["uid"] == "prometheus" for panel in dashboard["panels"])
    psi = next(panel for panel in dashboard["panels"] if panel["title"].startswith("Feature PSI"))
    steps = psi["fieldConfig"]["defaults"]["thresholds"]["steps"]
    assert steps[1]["value"] == 0.1
    assert steps[2]["value"] == 0.25


def test_default_compose_adds_prometheus_and_leaves_kafka_off():
    text = (ROOT / "docker-compose.yml").read_text()
    assert "prom/prometheus:v2.55.1" in text
    assert "grafana/grafana:11.4.0" in text
    assert "observability/prometheus/prometheus.yml" in text
    assert "observability/grafana/provisioning" in text
    assert "\n  kafka:" not in text
    assert "KAFKA_ENABLED" not in text
    e2e = (ROOT / "docker-compose.e2e.yml").read_text()
    assert "\n  kafka:" in e2e
