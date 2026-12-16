# Security Log Anomaly Detector

[![CI](https://github.com/dani4655/security-log-anomaly-detector/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dani4655/security-log-anomaly-detector/actions/workflows/ci.yml)
![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)

Security operations teams that watch a building do not get a clean "attack" label.
They get a door controller log: badge, door, time, granted or denied. Almost all of
it is people coming to work. The events that matter are rare and easy to miss in a
day's worth of swipes — a credential in a records room at 02:00, the same badge at
two ends of a campus at once, a stack of denials that looks like someone testing a
stolen card.

This service is a small backend for that review workflow. It stores badge events,
runs explainable rules, scores each swipe with an IsolationForest, and returns
alerts with a severity, a score, and a reason a person can read. Analysts can
acknowledge an alert or mark it as a false positive with a note.

The campus, badges, and logs are synthetic. Nothing in this repository is deployed.
The metrics below are a time split of the generated log: the forest is fit on the
earlier part, and the last week is held out. They are not a claim about a live building.

## Architecture

```mermaid
flowchart LR
  subgraph ingest [Ingest]
    JSON[POST /events]
    CSV[POST /events/upload]
  end
  DB[(PostgreSQL)]
  Rules[Access rules]
  Features[Per-swipe features]
  Forest[IsolationForest]
  Routes[Patrol routes]
  Patrol[Patrol analysis]
  Alerts[Alerts]
  Analyst[Analyst]

  JSON --> DB
  CSV --> DB
  Routes --> Patrol
  DB --> Rules
  DB --> Features --> Forest
  DB --> Patrol
  Rules --> Alerts
  Forest --> Alerts
  Patrol --> Alerts
  Alerts --> DB
  Analyst -->|acknowledge or false positive| Alerts
```

Gate events can also arrive from [site-access-manager](https://github.com/dani4655/site-access-manager).
That service commits the gate decision and an outbox row in one database transaction,
and a relay copies the row to Kafka. This detector's consumer is a separate
process. It is off unless `KAFKA_ENABLED=true`.

```mermaid
flowchart LR
  SAM[Site Access Manager]
  Outbox[(outbox_event)]
  Kafka[Kafka site.gate-events]
  Consumer[detector.consumer]
  Detector[Detector ingest and scoring]
  DB[(PostgreSQL)]
  Alerts[Alerts]

  SAM --> Outbox --> Kafka --> Consumer --> Detector --> DB
  Detector --> Alerts --> DB
```

Glassmere Campus is a fictional site plan: ten doors, coordinates in meters, and a
brisk indoor pace of 3 m/s. Rules use that plan. The forest never sees the planted
labels. Site-access-manager's demo gates are extra readers on the same plan, listed
after this table.

| Door | Zone | Sensitivity |
| --- | --- | --- |
| HC-A1 | Atrium | low |
| HC-A2 | Cafe | low |
| HC-N1 | Office North | low |
| HC-S1 | Office South | low |
| HC-W1 | Workshop | medium |
| HC-L2 | Lab 200 | medium |
| HC-L3 | Lab 300 | medium |
| HC-H1 | Server Hall | high |
| HC-H2 | Records Cage | high |
| HC-C1 | Isolation Suite | critical |

Site-access-manager publishes zone codes and gate names, not these HC ids. The
demo seed (`V1000__demo.sql`) and `docs/events.md` define the pairs below. The
consumer maps each pair onto a catalog door before the same ingest path as
`POST /events`. `HFC` is the demo site code, used when a read has no zone.
Sensitivity is the contract's `low` / `medium` / `high` / `critical`. SAM does
not need a code change for this.

| SAM gate | SAM zone | Door | Sensitivity |
| --- | --- | --- | --- |
| Gate A | LOBBY | GA-LOBBY | low |
| Gate A | PRODUCTION | GA-PRODUCTION | medium |
| Gate A | CLEANROOM | GA-CLEANROOM | high |
| Gate A | DATA_HALL | GA-DATA_HALL | critical |
| Gate A | HFC | GA-HFC | low |
| Gate B | LOBBY | GB-LOBBY | low |
| Gate B | PRODUCTION | GB-PRODUCTION | medium |
| Gate B | CLEANROOM | GB-CLEANROOM | high |
| Gate B | DATA_HALL | GB-DATA_HALL | critical |
| Gate B | HFC | GB-HFC | low |

## Run the demo

Docker Compose starts Postgres, applies the Alembic migration, loads the fixed
seed (seed 42), fits the forest, and serves the API. The demo API key is
`demo-api-key`. It is a local placeholder.

```bash
docker compose up --build
```

When `/health` returns ok:

```bash
curl -s http://localhost:8000/health

curl -s -H "X-API-Key: demo-api-key" \
  "http://localhost:8000/alerts?severity=critical&limit=5"

curl -s -H "X-API-Key: demo-api-key" \
  http://localhost:8000/alerts/1

curl -s -H "X-API-Key: demo-api-key" \
  -X PATCH http://localhost:8000/alerts/1 \
  -H "Content-Type: application/json" \
  -d '{"status":"acknowledged","note":"night work was scheduled"}'

curl -s -H "X-API-Key: demo-api-key" \
  http://localhost:8000/badges/EMP-001/profile

curl -s -H "X-API-Key: demo-api-key" \
  http://localhost:8000/model/metrics

curl -s -H "X-API-Key: demo-api-key" \
  "http://localhost:8000/patrols/shifts?max_score=60"
```

The same Compose file also starts Prometheus on port 9090, Alertmanager on
port 9093, and Grafana on port 3000. Grafana signs in anonymously as a viewer.
The local admin user is `admin` / `admin`, a placeholder like the API key.
The provisioned dashboard reads the Prometheus scrape of `/metrics`. Kafka
stays off unless you use `docker-compose.e2e.yml`.

Interactive docs are at [http://localhost:8000/docs](http://localhost:8000/docs).
Health, `/metrics`, and the docs do not require a key. Every other route does
(`X-API-Key`).

The Postgres volume keeps the seed across restarts. To load it again, remove the
volume (`docker compose down -v`) and start over.

### Without Docker

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
export DATABASE_URL=sqlite+pysqlite:///./var/demo.db
export API_KEY=demo-api-key
export SEED_ON_STARTUP=true
mkdir -p var
alembic upgrade head
uvicorn detector.main:app --reload
```

Regenerate the CSV on its own:

```bash
python scripts/generate_logs.py --output data/synthetic_badge_events.csv --seed 42
```

## Real-time gate events

`python -m detector.consumer` subscribes to `site.gate-events`. Each record is
mapped onto `EventCreate` with the v1 field table in site-access-manager
`docs/events.md`, then stored and scored by the same function as `POST /events`.
`eventId` is read from the Kafka header of that name, and from the payload when
the header is missing. A second delivery of the same id is skipped.
`processed_events` (Alembic `0003_processed_events`) stores that Kafka id. The
detector still assigns its own integer id when it stores the swipe.

Malformed JSON and any `schemaVersion` other than `1` are published to
`site.gate-events.dlq` with an `error-reason` header. A catalog rejection takes
the same path, because retrying it would never succeed. A transient database
error is retried with exponential backoff, and the offset stays uncommitted
until the write succeeds. Delivery is at least once. The dedupe makes that safe.

`GET /model/metrics` adds `kafka_consumed`, `kafka_deduped`, `kafka_dlq`, and
`kafka_consumer_lag` once a model has been trained. The same payload includes
`in_sample`, `holdout`, and the false-positive rates from the last train.
The route is still 404 before a model exists. The demo seed trains a model on
startup, so the counters are on that payload. `kafka_consumer_lag` is the last
sample of messages still unread, summed across the partitions the consumer
has assigned.

`KAFKA_ENABLED` defaults to false. The API process does not connect to a broker.
The compose demo above is unchanged.

### End-to-end

Stop the demo compose first if it is using ports 8000 or 9092. Then:

```bash
docker compose -f docker-compose.e2e.yml up --build
```

Kafka is a single node in KRaft mode. The API loads the synthetic seed. The
consumer joins `site.gate-events`. The `swipe` container publishes one
contract-compliant `gate.entry` for synthetic person `1042` at the Isolation
Suite (`HC-C1`) at 02:14 America/Chicago, then prints the alert. The rule is
`off_hours_sensitive`. The same event id is reused, so running the script again
counts as a duplicate.

From the host, against that stack:

```bash
python scripts/e2e_after_hours_swipe.py
```

`KAFKA_BOOTSTRAP_SERVERS` defaults to `localhost:9092`, `DETECTOR_URL` to
`http://localhost:8000`, and `API_KEY` to `demo-api-key`.

Site Access Manager is optional. The `sam` profile builds it from
`https://github.com/dani4655/site-access-manager` and points its outbox relay
at this broker. `sam-checkin` logs in as the demo guard and checks in permit
`PRM-2026-10004` at Gate A, zone id 2 (`PRODUCTION` in the demo seed). The
consumer maps that read to `GA-PRODUCTION` and stores it. The script then
prints the detector badge profile for that person id. The check-in time is
SAM's clock. Staffed hours here are 06:00–20:00 America/Chicago, so this
check-in is the ingestion proof. The `swipe` container is still the after-hours
anomaly. Nothing in either repository is deployed. SAM's publisher is unchanged.

```bash
docker compose -f docker-compose.e2e.yml --profile sam up --build
```

From the host, once SAM is healthy:

```bash
SAM_URL=http://localhost:8080 python scripts/e2e_sam_checkin.py
```

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Process and database status |
| GET | `/metrics` | Prometheus text exposition. No API key |
| POST | `/events` | One event, a JSON array, or `{"events": [...]}` |
| POST | `/events/upload` | CSV upload |
| GET | `/alerts` | Filter by severity, zone, site-local date, status, or badge. `include_suppressed` defaults to false |
| GET | `/alerts/{id}` | One alert, including a suppressed row |
| PATCH | `/alerts/{id}` | Acknowledge, or mark false positive with a note and an optional reason |
| GET | `/badges/{id}/profile` | Hours, zones, denial rate, open alerts |
| POST | `/suppressions` | One scope (badge, door, or zone), a time window, an expiry, and `created_by` |
| GET | `/suppressions` | List suppression rules, including expired ones |
| DELETE | `/suppressions/{id}` | Delete one rule and clear flags no remaining rule covers |
| POST | `/model/train` | Fit on events before the last week, excluding confirmed false positives, and rescore |
| GET | `/model/metrics` | In-sample and holdout precision, recall, and F1, false-positive rates, and Kafka counters |
| GET | `/model/drift` | Per-feature PSI of recent occupant events against the active model's training window |
| GET | `/model/versions` | Training window, parameters, and metrics for each fit |
| GET | `/patrols/routes` | List patrol routes |
| POST | `/patrols/routes` | Define a route: ordered readers and an interval |
| GET | `/patrols/shifts` | List scored shifts; filter by guard, date, and score |
| GET | `/patrols/shifts/{id}` | One shift: metrics, findings, timeline, and patrol alerts |
| GET | `/patrols/guards/{badge_id}/summary` | Per-shift scores for one guard |

Dates in filters are America/Chicago calendar dates. Stored timestamps are UTC.
Door, zone, and sensitivity must match the catalog above.

A single swipe:

```bash
curl -s -H "X-API-Key: demo-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "badge_id": "EMP-014",
    "person_type": "employee",
    "door_id": "HC-C1",
    "zone": "Isolation Suite",
    "zone_sensitivity": "critical",
    "occurred_at": "2026-01-21T08:14:00Z",
    "result": "granted"
  }' \
  http://localhost:8000/events
```

## Sample alert

This is the `EMP-001` alert from the v1 fit in `python -m detector.evaluate`.
`EMP-001` is an office badge.
It has no grant for the Isolation Suite, and the swipe is at 02:14 local time.
The alert score is the higher of the rule score and the forest score.

```json
{
  "id": 36,
  "badge_id": "EMP-001",
  "zone": "Isolation Suite",
  "door_id": "HC-C1",
  "zone_sensitivity": "critical",
  "severity": "critical",
  "score": 0.96,
  "reasons": [
    "Granted entry to Isolation Suite (critical sensitivity) at 2026-01-21 02:14 America/Chicago, outside staffed hours (06:00-20:00 America/Chicago).",
    "First granted access to Isolation Suite (critical sensitivity) for badge EMP-001 at 2026-01-21 02:14 America/Chicago. 36 earlier swipes, none of them a grant for this zone.",
    "IsolationForest agrees with score 0.81: local hour 02:00 is outside the usual 07:00-18:00 movement (training median hour 9); the badge has no earlier grant for this sensitive zone in the loaded history."
  ],
  "detectors": [
    "off_hours_sensitive",
    "first_time_sensitive_zone",
    "isolation_forest"
  ],
  "event_ids": [1796],
  "occurred_at": "2026-01-21T08:14:00Z",
  "status": "open",
  "note": null,
  "feedback_reason": null,
  "suppressed": false
}
```

## Analyst feedback loop

An analyst can mark a false positive, suppress a scope for a while, and retrain.
Nothing is dropped. A false-positive row stays, with the note and an optional
reason: `known_shift_pattern`, `maintenance`, `tailgating_drill`, or `other`.
`POST /model/train` **excludes** the event ids on those alerts from the
IsolationForest fit when they fall in the training window. They are not
down-weighted. Later swipes can still use them as history. Rules do not read
the feedback.

A suppression rule has exactly one scope (badge, door, or zone), an inclusive
time window, an expiry, and `created_by`. Matching alerts are stored and
flagged `suppressed`. `GET /alerts` hides them unless `include_suppressed=true`.
`GET /alerts/{id}` still returns the row. A rule stops matching at `expires_at`.
Deleting it clears the flag when no other rule covers the alert. Suppressed
alerts still count in `GET /model/metrics`.

The fit uses non-guard events before the last seven days. The last week is the
holdout. Each train appends a `model_versions` row with the window, the
parameters (including the excluded event ids), and the metrics.

`python -m detector.evaluate` repeats that loop on the seed-42 log and prints
v1 against v2. The numbers in the next section are that command's output.

```mermaid
flowchart LR
  Alerts[Stored alerts]
  Analyst[Analyst]
  Reason[False-positive reason]
  Rules[Suppression rules]
  Train[POST /model/train]
  Forest[IsolationForest]
  Versions[model_versions]
  Holdout[Holdout metrics]

  Alerts --> Analyst
  Analyst -->|note and reason| Reason
  Analyst -->|badge, door, or zone| Rules
  Reason -->|exclude event ids| Train
  Train --> Forest
  Train --> Versions
  Forest --> Alerts
  Rules -->|flag suppressed, keep the row| Alerts
  Versions --> Holdout
```

```bash
curl -s -H "X-API-Key: demo-api-key" \
  -X PATCH http://localhost:8000/alerts/1 \
  -H "Content-Type: application/json" \
  -d '{"status":"false_positive","feedback_reason":"maintenance","note":"door hardware was being replaced"}'

curl -s -H "X-API-Key: demo-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "badge_id": "EMP-014",
    "starts_at": "2026-01-20T00:00:00Z",
    "ends_at": "2026-01-21T00:00:00Z",
    "expires_at": "2026-02-01T00:00:00Z",
    "created_by": "analyst-1"
  }' \
  http://localhost:8000/suppressions
```

## Measured metrics

From `python -m detector.evaluate` on seed 42. The log has 2,234 events, 48
occupant badges, and 118 planted events. Patrol alerts are not in this run.
The holdout starts at `2026-01-17T00:08:43Z`. The training window is the 1,475
non-guard events from `2026-01-05T07:40:00Z` up to that cut. Planted events are
split 59 / 59. Each window has 1,416 and 700 non-planted events.

Two unlabeled patterns are in the log on purpose. `MNT-001` is a maintenance
crew: workshop at 01:40 and the cafe at 01:55, every weekday. `EMP-040` is an
early shift: Office North at 05:15, then a normal daytime round. Neither badge
has a planted event. Rules do not fire on them. v1's forest flags every
maintenance pair, and it flags the 05:15 swipe on 14-16 January and on 19-23
January.

v1 is that fit, with no feedback. The analyst step then marks the 13 benign
access alerts in the training window: 10 `maintenance` (`MNT-001`) and 3
`known_shift_pattern` (`EMP-040`). Twenty-four training alerts that contain a
planted event are left alone. None of those 13 alerts mixed a planted event
with an unlabeled one. v2 excludes those 23 event ids from the forest (1,452
events in the fit). It also writes one badge-scoped suppression per badge,
from that badge's first swipe through `2026-01-31T00:08:43Z`, expiring 30 days
after the later of that horizon and the clock. No planted event was on a
suppressed alert.

Operational numbers are access alerts with `suppressed` false. That is the
queue an analyst sees. `GET /model/metrics` does not do this: a suppressed
alert still counts there. The holdout false-positive rate stored on the model,
before exclusion versus after exclusion, is 0.0214 either way. Leaving the
training false positives out of the forest does not stop the same night and
early-shift swipes from being flagged in the holdout.

### Holdout, analyst-visible

| | v1 | v2 |
| --- | ---: | ---: |
| Precision | 0.7857 | 1.0 |
| Recall | 0.9322 | 0.9661 |
| F1 | 0.8527 | 0.9828 |
| False-positive rate | 0.0214 | 0.0 |
| False positives | 15 | 0 |
| True positives | 55 | 57 |
| False negatives | 4 | 2 |
| Alert count | 35 | 27 |

The false-positive rate is non-planted events on an analyst-visible access
alert, divided by the 700 non-planted holdout events. v1 flags 15 of them.
v2 shows none of them, because the two suppression rules cover the holdout
copies. Recall rises because v2 flags the two Saturday grants on 17 January
(`EMP-003`, `EMP-004`). That is the forest change. The drop from 15 false
positives to 0 is the suppression, not the exclusion.

### In-sample, analyst-visible

| | v1 | v2 |
| --- | ---: | ---: |
| Precision | 0.7013 | 1.0 |
| Recall | 0.9153 | 0.9153 |
| F1 | 0.7941 | 0.9558 |
| False-positive rate | 0.0162 | 0.0 |
| False positives | 23 | 0 |
| True positives | 54 | 54 |
| False negatives | 5 | 5 |
| Alert count | 37 | 24 |

In-sample recall does not move. The same five planted events stay missed.

### What got worse

On the detector score, where suppressed alerts still count, v2 is not strictly
better. Holdout false positives stay 15 of 700 (rate 0.0214). In-sample false
positives rise from 23 to 25 (rate 0.0162 to 0.0177, precision 0.7013 to
0.6835). The two new flags are `EMP-040` at 05:15 on 12 January and 13
January, which v1 did not flag. Taking the early-shift rows out of the fit
made those two look more anomalous. The suppression hides them from the
queue, which is why the analyst-visible in-sample rate is 0.0. Holdout
detector precision does rise, from 0.7857 to 0.7917, only because the two
extra Saturday detections are true positives. Holdout detector alerts go from
35 to 37.

Recall by planted type on the full log:

| Type | Planted | v1 detected | v2 detected |
| --- | ---: | ---: | ---: |
| off_hours | 12 | 12 | 12 |
| impossible_travel | 20 | 20 | 20 |
| denial_burst | 48 | 48 | 48 |
| concurrent_use | 20 | 20 | 20 |
| first_time_zone | 8 | 8 | 8 |
| odd_hour | 6 | 1 | 1 |
| weekend_access | 4 | 0 | 2 |

The v2 weekend detections are the holdout pair. The two Saturday grants on
10 January stay missed, and five of the six 19:40 workshop swipes stay
missed. Scores for those misses are under design decisions.

## Observability and drift

`GET /metrics` is a Prometheus text scrape. It counts HTTP requests and
latency by route template, events stored by source, and detectors on newly
inserted alerts by type and severity. An alert with two detectors increments
the counter twice. Updating an open alert does not. The scoring histogram is
the time to score the stored occupant log with the active IsolationForest.
Kafka consumed, deduped, and dead-letter totals, plus consumer lag, are gauges
copied from the database on each scrape, because the consumer is a separate
process. Lag is 0 on that scrape until the consumer has stored a sample.
`GET /model/metrics` still returns null for lag in that case. The active model
version is both a gauge (`detector_active_model_version`) and an info metric
(`detector_active_model_info`). Per-feature PSI is the gauge
`detector_feature_psi`. Scrapes recompute PSI and do not write `drift_checks`.

Population Stability Index compares two distributions. For each bin,

`PSI = sum((recent_share - reference_share) * ln(recent_share / reference_share))`.

The reference is every non-guard event in the active model version's training
window, `[window_start, window_end)`. The recent side is every non-guard event
at or after `window_end`. Guards stay out, the same way they stay out of the
forest. The features are site-local hour, door frequency, zone frequency,
events for the same badge in the same local hour (bins 1, 2, 3, 4, and 5 or
more), and the IsolationForest score in five bins from 0 to 1. A bin that is
empty on one side is floored to 0.000001 before the shares are normalized, so
the log stays finite. Bins empty on both sides are omitted.

PSI below 0.1 is `ok`. PSI from 0.1 up to but not including 0.25 is `warn`.
PSI of 0.25 or more is `drift`. `reliable` is true only when both windows have
at least 30 events. The status is still computed below that. `GET /model/drift`
returns each feature, the windows, the sample sizes, and the worst status. It
also stores one `drift_checks` row per feature (Alembic `0005_drift_checks`).

`observability/prometheus/rules/detector.yml` is loaded by the Compose
Prometheus. `DetectorDrift` fires when a feature's PSI stays above 0.25 for
15 minutes and both windows have at least 30 events. `AlertStorm`,
`ConsumerLagHigh`, `DLQGrowing`, and `HighScoringLatency` are in the same
file. Alertmanager accepts those alerts and does not forward them. The Grafana
dashboard JSON is committed and provisioned. Its panels are request rate,
request p95 latency, alerts by severity, Kafka lag, the dead-letter gauge,
and PSI by feature. Nothing in this repository is deployed.

The numbers below are the full output of `python scripts/demo_drift.py` on
this tree. The baseline is sixteen days of the same office-hour mix on the
fictional campus, with a fresh set of badges each day. After the fit, the
script inserts 160 granted swipes at `GA-DATA_HALL` at 02:00 America/Chicago
on 21 January. That reader is in the catalog and is absent from the baseline.
The run is deterministic on this interpreter. It is not a claim about a live
building.

```text
=== before ===
overall_status=ok
reliable=true
model_version_id=1
reference_samples=352
recent_samples=288
window_start=2026-01-05T14:00:00Z
window_end=2026-01-13T22:00:00Z
recent_start=2026-01-13T22:00:00Z
recent_end=2026-01-20T22:00:00Z
min_samples=30
ok_below=0.1
drift_at=0.25
hour_of_day psi=0.0102 status=ok reliable=true
door_frequency psi=0.0000 status=ok reliable=true
zone_frequency psi=0.0000 status=ok reliable=true
events_per_badge_per_hour psi=0.0000 status=ok reliable=true
anomaly_score psi=0.0551 status=ok reliable=true
=== after ===
overall_status=drift
reliable=true
model_version_id=1
reference_samples=352
recent_samples=448
window_start=2026-01-05T14:00:00Z
window_end=2026-01-13T22:00:00Z
recent_start=2026-01-13T22:00:00Z
recent_end=2026-01-21T08:19:00Z
min_samples=30
ok_below=0.1
drift_at=0.25
hour_of_day psi=6.8266 status=drift reliable=true
door_frequency psi=6.8183 status=drift reliable=true
zone_frequency psi=6.8183 status=drift reliable=true
events_per_badge_per_hour psi=6.8183 status=drift reliable=true
anomaly_score psi=0.3395 status=drift reliable=true
```

Before the night cluster, overall status is `ok`. The largest PSI is
`anomaly_score` at 0.0551. After the cluster, overall status is `drift`.
Hour of day is 6.8266. Door frequency, zone frequency, and events per badge
per hour are 6.8183. The anomaly-score PSI is 0.3395. Reference size stays
352. The recent window grows from 288 events to 448.

```bash
python scripts/demo_drift.py

curl -s http://localhost:8000/metrics

curl -s -H "X-API-Key: demo-api-key" \
  http://localhost:8000/model/drift
```

## Design decisions

**Rules plus a forest, not either one alone.** A rule is something an analyst
can point at: staffed hours are 06:00–20:00 local, five denials inside ten
minutes, two readers faster than a 3 m/s walk. Those alerts do not depend on
a model version. IsolationForest is there for combinations and for near-misses
the rules do not name. It is unsupervised, so a deployment would not need a
labeled history of attacks. Here it corroborates a rule alert when its score
is at least 0.60, and it may open its own alert only if it flags the swipe
*and* a feature is already outside routine movement (before 06:00, hour 19 or
later, a weekend, impossible speed, or five denials in the trailing hour).
That gate is deliberate. On this log the forest also flags ordinary single
misreads, because a lone denial is rare. Those are not turned into alerts.

**What the model did not catch.** No rule fires for a workshop grant at 19:40.
The zone is medium and the clock is inside the staffed window. On the v1 fit
the forest flags one of those six swipes: `CON-008` on 21 January, score
0.584, decision -0.017. `CON-005`, `CON-006`, and `CON-007` on 9 January score
0.2972 (decision 0.043). `EMP-021` scores 0.2428 and `EMP-022` scores 0.2561.
Those five stay inliers. Four Saturday morning grants at a badge's normal door
are weekend candidates. v1 scores them 0.1675 on 10 January (`EMP-001`,
`EMP-002`) and 0.3442 on 17 January (`EMP-003`, `EMP-004`) and flags none.
After the false-positive events are excluded, the 17 January pair is flagged
and the 10 January pair is not. A weekend rule was not added: "off hours" in
this service means the clock, not the day of the week.

**False positives.** `PATCH /alerts/{id}` with `status: false_positive` requires
a note and accepts a reason (`known_shift_pattern`, `maintenance`,
`tailgating_drill`, or `other`). The row is kept. The next detection run
matches it by a fingerprint of badge, rule names, and event ids, and does not
open a second alert. The next `POST /model/train` excludes that alert's event
ids from the IsolationForest fit. Rules do not use the feedback. A suppression
rule flags matching alerts `suppressed` and leaves the row in place. Single
misreads are also damped in the feature builder: the trailing-hour denial rate
is capped at 0.2 until five denials are present, so one bad tap does not
outrank a burst.

**Labels are not features.** `planted_anomaly` and `anomaly_type` exist so the
metrics endpoint can score the detector. The rule functions and the forest
matrix do not read them.

**Guards are not occupant anomalies.** A guard is supposed to open doors,
including sensitive rooms. Those swipes are left out of the access rules and
out of the forest fit, and scored as patrol quality instead. The tradeoff is
real: a stolen guard card does not raise an off-hours or impossible-travel
alert. A rushed sequence shows up as a patrol finding.

**Tests use SQLite. The demo uses Postgres.** The SQLAlchemy models and the
Alembic migration are the same schema. Integration tests call the API through
the ASGI app. The recall test loads the seed-42 CSV and asserts recall of at
least 0.8, and recall of 1.0 on the five rule-backed types.

## Patrol quality from badge readers

A security operations manager does not need a separate patrol-tag reader.
The guard already opens doors. Those swipes are the checkpoints. This service
treats an ordered list of readers as a route, and scores each shift from the
granted swipes inside the shift window.

The demo route is `Perimeter`: Atrium, Office North, Workshop, Lab 200,
Server Hall, Isolation Suite, expected every 90 minutes. Six synthetic guard
badges (`GRD-001` through `GRD-006`) cover a clean week plus planted problems:
skipped sensitive rooms, a multi-hour gap, five rounds that are faster than a
walk, a shift that never leaves the atrium, and a shift with no swipe at all.

For each shift the API stores:

| Metric | Meaning |
| --- | --- |
| Coverage | Share of route doors with a granted swipe |
| Completed rounds | How many times every route door was opened, in one pass |
| Max gap | Longest quiet stretch, including from shift start to the first swipe and from the last swipe to shift end |
| Average round duration | Mean time from the first door of a completed round to the last |
| Route-order adherence | Share of door changes that move to the next reader on the route, wrapping from the last back to the first |
| Sensitive-zone coverage | Share of high/critical zones on the route that were opened |
| Score | 0–100. Coverage 40, sensitive rooms 15, gap 20, order 15, rounds 10. A round faster than the 3 m/s walk subtracts 25 |

A gap longer than 1.5 times the interval raises `patrol_gap`. A missed door
raises `zone_not_patrolled` (high if a sensitive room was missed). A round
faster than the walk raises `rushed_round`. No granted swipe raises
`no_patrol_in_shift` and scores 0. Those rows use the same alert table as
access anomalies, so acknowledge and false-positive still apply. Reviewed
rows are not reopened. They are not counted in the access precision/recall
above.

`GRD-001` walks the route five times per shift and scores 100. This is
`GRD-002` on 6 January, from the seeded API. The guard walked the first four
doors and never opened Server Hall or the Isolation Suite. Score 58.3.
The live payload also includes `route_id`, a 20-row `timeline`, and the
alert's `event_ids` (those granted route swipes). The block below keeps the
metrics, the findings, and the alert reason.

```bash
curl -s -H "X-API-Key: demo-api-key" \
  http://localhost:8000/patrols/shifts/4
```

```json
{
  "id": 4,
  "badge_id": "GRD-002",
  "route_name": "Perimeter",
  "starts_at": "2026-01-06T14:00:00Z",
  "ends_at": "2026-01-06T22:00:00Z",
  "coverage_pct": 66.7,
  "completed_rounds": 0,
  "expected_rounds": 5,
  "max_gap_minutes": 91.0,
  "route_order_adherence": 0.79,
  "sensitive_zone_coverage_pct": 0.0,
  "score": 58.3,
  "findings": [
    "Visited 4 of 6 route doors (66.7% coverage).",
    "Completed 0 rounds; about 5 are expected at a 90-minute interval.",
    "Longest gap without a granted swipe was 91 minutes, from 2026-01-06 12:49 America/Chicago to 2026-01-06 14:20 America/Chicago. The route interval is 90 minutes.",
    "Route-order adherence was 0.79: 15 of 19 door changes followed the route.",
    "Sensitive-zone coverage was 0.0%: Server Hall missed; Isolation Suite missed.",
    "Not opened on this shift: Server Hall (HC-H1, high), Isolation Suite (HC-C1, critical)."
  ],
  "alerts": [
    {
      "id": 49,
      "badge_id": "GRD-002",
      "zone": "Isolation Suite",
      "door_id": "HC-C1",
      "zone_sensitivity": "critical",
      "severity": "high",
      "score": 0.84,
      "reasons": [
        "Route Perimeter missed Server Hall (HC-H1, high), Isolation Suite (HC-C1, critical) between 2026-01-06 08:00 America/Chicago and 2026-01-06 16:00 America/Chicago."
      ],
      "detectors": ["zone_not_patrolled"],
      "occurred_at": "2026-01-06T22:00:00Z",
      "status": "open"
    }
  ]
}
```

The 91-minute gap is reported and is not an alert: the alert threshold is
1.5 times the 90-minute interval. The alert is the missed sensitive rooms.

Routes are defined with `POST /patrols/routes` and listed with
`GET /patrols/routes`. `GET /patrols/shifts` filters by `guard`, `date`,
`min_score`, and `max_score`. `GET /patrols/guards/GRD-001/summary` returns
one score per shift. A denied swipe is on the timeline and does not count as
a visit.

A swipe proves the badge was presented at that door. It does not prove the
guard looked at the room, and it will not notice a patrol that stays inside
a zone with no reader.

## Tests and CI

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
python -m detector.evaluate
python scripts/demo_drift.py
```

GitHub Actions on pull requests runs ruff, pytest, and `docker build`. The
Kafka broker test is skipped in the unit job. The docker job runs it with
Testcontainers:

```bash
REQUIRE_KAFKA_INTEGRATION=true pytest tests/test_kafka_integration.py
```

## Layout

```
src/detector/            FastAPI app, models, seed, synthetic log, evaluation, Kafka consumer
src/detector/services/   rules, features, forest, patrol scores, alert pipeline, PSI, Prometheus
scripts/generate_logs.py CSV generator for occupant swipes
scripts/generate_patrols.py guard shifts and planted patrol problems
scripts/demo_drift.py    PSI before and after a shifted synthetic pattern
scripts/e2e_after_hours_swipe.py contract-compliant swipe against the e2e stack
scripts/e2e_sam_checkin.py demo SAM check-in, then the detector badge profile
alembic/                 Postgres migrations, including drift_checks
observability/           Prometheus rules, Alertmanager, Grafana dashboard
docker-compose.e2e.yml   Kafka, detector, consumer, optional site-access-manager
tests/                   rules, patrol metrics, API, recall, feedback, migration, Kafka, PSI
```

## Limitations

- Each ingest, including a Kafka message, rebuilds open alerts from the stored log. The consumer is a separate process and connects only when `KAFKA_ENABLED` is true.
- Metrics are a time split of the synthetic log. Seed 42 plants anomalies on both sides of the cut. The holdout is the last week of that log, not a production evaluation. `python -m detector.evaluate` is the v1-versus-v2 comparison above.
- Confirmed false positives are excluded from the next IsolationForest fit. On this log that exclusion does not lower the holdout false-positive rate, and it flags two more early-shift swipes in the training window. The analyst-visible drop comes from the badge suppressions. Rules do not use the feedback. A suppression rule flags a matching alert and keeps the row. `GET /model/metrics` still counts that row.
- The model file lives on local disk for a single API process.
- The door catalog is fixed. Unknown doors are rejected rather than guessed. The site-access-manager demo gates and zone codes in the table above are part of that catalog.
- A patrol swipe proves the card was presented at a reader, not that the guard inspected the room. A zone with no reader cannot be scored.
- Access rules do not run on `person_type=guard`. See the patrol section.
- Drift PSI compares the stored occupant log with the active model's training window. It is not a live-building monitor. Below 30 events in either window, `reliable` is false and `DetectorDrift` does not fire. `GET /metrics` publishes Kafka lag as 0 until the consumer stores a sample.
