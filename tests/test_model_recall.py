"""Fixed-seed evaluation. Rule-backed anomalies should be fully recovered."""

import io

from detector.synthetic import EXPECTED_COUNTS, generate_events

RULE_TYPES = (
    "off_hours",
    "impossible_travel",
    "concurrent_use",
    "denial_burst",
    "first_time_zone",
)


def test_recall_on_planted_anomalies(client, auth_headers):
    frame = generate_events(42)
    buffer = io.StringIO()
    frame.to_csv(buffer, index=False)
    uploaded = client.post(
        "/events/upload",
        files={"file": ("logs.csv", buffer.getvalue(), "text/csv")},
        headers=auth_headers,
    )
    assert uploaded.status_code == 201, uploaded.text
    assert uploaded.json()["inserted"] == len(frame)

    trained = client.post("/model/train", headers=auth_headers)
    assert trained.status_code == 200, trained.text
    body = trained.json()
    assert body["recall"] >= 0.8, body
    assert 0.0 <= body["precision"] <= 1.0
    assert body["planted_events"] == sum(EXPECTED_COUNTS.values())
    for name in RULE_TYPES:
        assert body["by_type"][name]["recall"] == 1.0, body["by_type"]
    assert "in-sample" in body["evaluation_note"]
    assert "holdout" in body["evaluation_note"]
    assert body["feedback_policy"] == "exclude"
    assert body["excluded_event_count"] == 0
    split_planted = body["in_sample"]["planted_events"] + body["holdout"]["planted_events"]
    assert split_planted == body["planted_events"]
    assert body["false_positive_rate_before_feedback"] == body["false_positive_rate_after_feedback"]
    assert body["kafka_consumed"] == 0
    assert body["kafka_deduped"] == 0
    assert body["kafka_dlq"] == 0
    assert body["kafka_consumer_lag"] is None

    metrics = client.get("/model/metrics", headers=auth_headers)
    assert metrics.status_code == 200
    assert metrics.json()["recall"] == body["recall"]
    assert metrics.json()["f1"] == body["f1"]
    assert metrics.json()["holdout"] == body["holdout"]
    assert metrics.json()["in_sample"] == body["in_sample"]
    assert metrics.json()["kafka_consumed"] == 0
