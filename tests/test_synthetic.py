"""The fixed-seed log plants the catalog and does not trip rules on normal swipes."""

import runpy
import sys

import pandas as pd

from detector.services.rules import detect_rules
from detector.synthetic import EXPECTED_COUNTS, frame_to_swipes, generate_events

RULE_TYPES = {
    "off_hours",
    "impossible_travel",
    "concurrent_use",
    "denial_burst",
    "first_time_zone",
}
MODEL_TYPES = {"odd_hour", "weekend_access"}


def test_seed_is_stable_and_counts_match():
    first = generate_events(42)
    second = generate_events(42)
    assert first.equals(second)
    planted = first[first["planted_anomaly"]]
    counts = planted["anomaly_type"].value_counts().to_dict()
    assert counts == EXPECTED_COUNTS
    assert len(first) > 1000


def test_planted_and_benign_patterns_span_the_holdout():
    frame = generate_events(42)
    times = pd.to_datetime(frame["occurred_at"], utc=True)
    cutoff = times.max() - pd.Timedelta(days=7)
    planted_times = pd.to_datetime(frame.loc[frame["planted_anomaly"], "occurred_at"], utc=True)
    assert (planted_times < cutoff).any()
    assert (planted_times >= cutoff).any()
    for badge_id in ("MNT-001", "EMP-040"):
        rows = frame[frame["badge_id"] == badge_id]
        assert not rows.empty
        assert not rows["planted_anomaly"].any()
        badge_times = pd.to_datetime(rows["occurred_at"], utc=True)
        assert (badge_times < cutoff).any()
        assert (badge_times >= cutoff).any()
    early = frame[frame["badge_id"] == "EMP-040"]
    local = pd.to_datetime(early["occurred_at"], utc=True).dt.tz_convert("America/Chicago")
    assert (local.dt.hour == 5).any()
    crew = frame[frame["badge_id"] == "MNT-001"]
    assert set(crew["door_id"]) == {"HC-W1", "HC-A2"}


def test_rules_catch_gross_anomalies_and_ignore_the_rest():
    frame = generate_events(42)
    swipes = frame_to_swipes(frame)
    hits = detect_rules(swipes)
    caught = {event_id for hit in hits for event_id in hit.event_ids}
    problems: list[str] = []
    for swipe, row in zip(swipes, frame.itertuples(index=False), strict=True):
        kind = row.anomaly_type if isinstance(row.anomaly_type, str) else None
        flagged = swipe.event_id in caught
        if kind in RULE_TYPES and not flagged:
            problems.append(
                f"missed {kind} {swipe.badge_id} {swipe.occurred_at} door {swipe.door_id}"
            )
        if kind in MODEL_TYPES and flagged:
            problems.append(f"rule fired on {kind} {swipe.badge_id} {swipe.occurred_at}")
        if not row.planted_anomaly and flagged:
            problems.append(
                "unlabeled swipe flagged "
                f"{swipe.badge_id} {swipe.occurred_at} {swipe.door_id} {swipe.result}"
            )
    assert not problems, "\n".join(problems[:40])
    for hit in hits:
        assert hit.reasons
        assert 0 < hit.score <= 1
        assert hit.severity in {"low", "medium", "high", "critical"}


def test_generate_logs_script_writes_csv(tmp_path):
    output = tmp_path / "events.csv"
    argv = sys.argv
    sys.argv = ["generate_logs.py", "--output", str(output), "--seed", "42"]
    try:
        runpy.run_path("scripts/generate_logs.py", run_name="__main__")
    finally:
        sys.argv = argv
    text = output.read_text(encoding="utf-8")
    assert "badge_id" in text.splitlines()[0]
    assert "planted_anomaly" in text.splitlines()[0]
    assert len(text.splitlines()) > 1000
