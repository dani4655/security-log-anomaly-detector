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
`demo-api-key`. It is a local placeholder. JWT demo users are listed in
[Access control](#access-control).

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
  http://localhost:8000/model/drift

curl -s http://localhost:8000/metrics

curl -s -H "X-API-Key: demo-api-key" \
  "http://localhost:8000/patrols/shifts?max_score=60"
```

Prometheus is on [http://localhost:9090](http://localhost:9090) and Grafana is on
[http://localhost:3000](http://localhost:3000). Grafana signs in as `admin` / `admin`,
a local placeholder, and also allows an anonymous viewer. The provisioned
dashboard is **Detector observability**. Kafka is not started by this compose file.

Interactive docs are at [http://localhost:8000/docs](http://localhost:8000/docs).
Health and the docs do not require a key. Every other route does (`X-API-Key`).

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
| POST | `/auth/token` | Issue a short-lived JWT for a synthetic demo user |
| POST | `/events` | One event, a JSON array, or `{"events": [...]}` |
| POST | `/events/upload` | CSV upload |
| GET | `/alerts` | Filter by severity, zone, site-local date, status, or badge. `include_suppressed` defaults to false |
| GET | `/alerts/{id}` | One alert, including a suppressed row |
| POST | `/alerts/{id}/investigation` | Read-only cited investigation summary. Does not change alert status |
| PATCH | `/alerts/{id}` | Acknowledge, or mark false positive with a note and an optional reason |
| GET | `/badges/{id}/profile` | Hours, zones, denial rate, open alerts |
| POST | `/suppressions` | One scope (badge, door, or zone), a time window, an expiry, and `created_by` |
| GET | `/suppressions` | List suppression rules, including expired ones |
| DELETE | `/suppressions/{id}` | Delete one rule and clear flags no remaining rule covers |
| POST | `/model/train` | Fit on events before the last week, excluding confirmed false positives, and rescore |
| GET | `/model/metrics` | In-sample and holdout precision, recall, and F1, false-positive rates, and Kafka counters |
| GET | `/model/drift` | PSI of the recent window against the active model's training window |
| GET | `/metrics` | Prometheus text. No API key |
| GET | `/model/versions` | Training window, parameters, and metrics for each fit |
| GET | `/patrols/routes` | List patrol routes |
| POST | `/patrols/routes` | Define a route: ordered readers and an interval |
| GET | `/patrols/shifts` | List scored shifts; filter by guard, date, and score |
| GET | `/patrols/shifts/{id}` | One shift: metrics, findings, timeline, and patrol alerts |
| GET | `/patrols/guards/{badge_id}/summary` | Per-shift scores for one guard |
| POST | `/webhooks` | Register a receiver. The plaintext secret is returned only here |
| GET | `/webhooks` | List receivers. Secrets are masked |
| PATCH | `/webhooks/{id}` | Update a receiver |
| DELETE | `/webhooks/{id}` | Delete a receiver and its delivery rows |
| GET | `/webhooks/deliveries` | Filter by status, alert_id, or target_id |
| POST | `/webhooks/deliveries/{id}/replay` | Move a dead-letter row back to pending |
| POST | `/webhooks/dispatch-once` | Claim due deliveries and POST them once |
| POST | `/webhooks/escalate-once` | Run one SLA escalation sweep |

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

## Observability & drift

`GET /metrics` is Prometheus text for this API process. It does not require an
API key. Request count and latency use the route template. Events ingested,
alerts inserted, and scoring time are counted in the process that handled
them. Kafka consumed, deduped, DLQ, and lag, the active `model_versions` id,
and per-feature PSI are gauges refreshed from the database on each scrape, so
they still show up when the consumer is a different process. Lag stays 0 until
the consumer has written a sample. An alert increments one series per detector
type on that alert, labeled with severity. Scoring time is one `sync_alerts`
pass: rules, IsolationForest, and the alert write.

`GET /model/drift` compares the recent window with the active model's training
window using population stability index (PSI):

```
PSI = sum (recent_share - reference_share) * ln(recent_share / reference_share)
```

The reference window is the non-guard swipes the forest was fit on, from
`window_start` up to `window_end`. The recent window is every non-guard swipe
at or after `window_end`. Guards are omitted. A bin that is empty on both
sides is dropped. A share of 0 is floored at `1e-6` and both sides are
renormalized, so a new door or hour stays finite. That floor is why a brand-new
category produces a large PSI: almost all of the mass sits in a bin the
reference did not have.

Status uses the rounded PSI. **ok** is below 0.1. **warn** is from 0.1 up to
but not including 0.25. **drift** is 0.25 or higher. The payload status is the
worst feature. Fewer than 30 samples on a side sets `limited_sample`. The
status is still the PSI band. An empty side has null PSI and status ok.

| Feature | What is compared |
| --- | --- |
| `hour_of_day` | 24 America/Chicago hours |
| `door_frequency` | Door ids seen in either window |
| `zone_frequency` | Zones seen in either window |
| `events_per_badge_per_hour` | Swipe counts in each badge-hour, binned `1`, `2`, `3`, `4-5`, `6-10`, `11+`. The sample size is the number of buckets |
| `anomaly_score` | One IsolationForest, with the active model's hyperparameters, fit on the training window after `prior_granted_visits_to_zone` is replaced by grants to that zone in the previous 7 days. Bins are `[0.0,0.2)`, `[0.2,0.4)`, `[0.4,0.6)`, `[0.6,0.8)`, `[0.8,1.0]`. Alert text still uses the production lifetime count |

`GET /model/drift` appends one `drift_checks` row per feature (Alembic
`0005_drift_checks`). A Prometheus scrape updates the PSI gauges and does not
write that table.

```mermaid
flowchart LR
  API[Detector API]
  Prom[Prometheus]
  Graf[Grafana]
  API -->|"GET /metrics"| Prom
  Prom --> Graf
```

`docker compose up` starts Prometheus and Grafana next to the API. Prometheus
loads `observability/prometheus/alerts.yml`. Grafana provisions the Prometheus
datasource and `observability/grafana/dashboards/detector.json`.

| Alert | Expression | For |
| --- | --- | --- |
| DetectorDrift | max PSI by feature above 0.25 | 15m |
| AlertStorm | more than 20 alert-series increments in 5m | 5m |
| ConsumerLagHigh | consumer lag above 1000 messages | 10m |
| DLQGrowing | DLQ total increased over 15m | 5m |
| HighScoringLatency | scoring p95 above 2 seconds | 10m |

The numbers below are the stdout of `python scripts/measure_drift.py` on this
tree. The first pair is the seed-42 demo. The shift is 224 unlabeled swipes:
badges `EMP-901` through `EMP-908`, door `GA-LOBBY`, four times at 02:10-02:16
America/Chicago on each of the seven local days after the log's last swipe.
The model is not retrained. The second pair is a repeated week at `HC-N1` at
09:00, then the same kind of night shift on `GA-LOBBY` for badges `EMP-400`
through `EMP-407`.

```
section=before
status=ok
model_version_id=1
reference_samples=1475 reference_start=2026-01-05T07:40:00+00:00 reference_end=2026-01-17T00:08:43+00:00
recent_samples=759 recent_start=2026-01-17T00:08:43+00:00 recent_end=2026-01-24T00:08:43+00:00
feature	psi	status	reference_samples	recent_samples
hour_of_day	0.045819	ok	1475	759
door_frequency	0.012690	ok	1475	759
zone_frequency	0.012690	ok	1475	759
events_per_badge_per_hour	0.002218	ok	1412	715
anomaly_score	0.031658	ok	1475	759

shift_events_inserted=224
section=after
status=drift
model_version_id=1
reference_samples=1475 reference_start=2026-01-05T07:40:00+00:00 reference_end=2026-01-17T00:08:43+00:00
recent_samples=983 recent_start=2026-01-17T00:08:43+00:00 recent_end=2026-01-30T08:16:00+00:00
feature	psi	status	reference_samples	recent_samples
hour_of_day	1.108300	drift	1475	983
door_frequency	2.881252	drift	1475	983
zone_frequency	2.881252	drift	1475	983
events_per_badge_per_hour	0.820588	drift	1412	771
anomaly_score	0.356930	drift	1475	983

section=repeated_week_before
status=ok
model_version_id=1
reference_samples=56 reference_start=2026-01-05T15:00:00+00:00 reference_end=2026-01-11T15:02:00+00:00
recent_samples=56 recent_start=2026-01-11T15:02:00+00:00 recent_end=2026-01-18T15:02:00+00:00
feature	psi	status	reference_samples	recent_samples
hour_of_day	0.000000	ok	56	56
door_frequency	0.000000	ok	56	56
zone_frequency	0.000000	ok	56	56
events_per_badge_per_hour	0.000000	ok	56	56
anomaly_score	0.000000	ok	56	56

repeated_week_shift_events_inserted=224
section=repeated_week_after
status=drift
model_version_id=1
reference_samples=56 reference_start=2026-01-05T15:00:00+00:00 reference_end=2026-01-11T15:02:00+00:00
recent_samples=280 recent_start=2026-01-11T15:02:00+00:00 recent_end=2026-01-25T08:16:00+00:00
feature	psi	status	reference_samples	recent_samples
hour_of_day	12.161429	drift	56	280
door_frequency	12.161429	drift	56	280
zone_frequency	12.161429	drift	56	280
events_per_badge_per_hour	6.907741	drift	56	112
anomaly_score	0.040286	ok	56	280
```

On the unshifted seed-42 split, every feature is under 0.1 and the status is
ok. The recent window is the holdout: 759 non-guard events. Anomaly-score PSI
there is 0.031658. After the `GA-LOBBY` night shift, hour, door, zone,
badge-hour rate, and anomaly score are all drift. Anomaly score moves from
0.031658 to 0.356930. On the repeated week, every feature is 0 before the
shift (status ok). After it, hour, door, and zone are 12.161429 and the
badge-hour rate is 6.907741. Anomaly score stays ok at 0.040286. The overall
status is drift.

The production alert score is a different path, and it false-alarms on this
same unshifted split. Its anomaly-score PSI is 1.241883. Dropping the 59
planted events on each side leaves PSI 1.302101. Five-fold out-of-fold scores
on the training window, compared with the production scores on the holdout,
are still drift at 1.187482. On the unlabelled events, hour, weekday, zone
sensitivity, denial rate, and distinct doors per hour have the same median
and 90th percentile in both windows. Travel speed is close: median 0.0031
versus 0.0032, and 90th percentile 0.0188 versus 0.0203.
`prior_granted_visits_to_zone` does not. It is a lifetime count of earlier
grants to that zone, so it grows as a badge ages: training median 5 and 90th
percentile 16, holdout median 20 and 90th percentile 28. The PSI score counts
grants in the previous 7 days instead (training median 4, holdout median 9,
90th percentile 10 on both sides) and fits one IsolationForest on the training
rows of that matrix. Both windows are then scored by that model. Training rows
are in-sample for it. On this seed that residual is the 0.031658 above. Alert
text still uses the lifetime count. Thresholds are unchanged: 0.1 and 0.25.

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

**The demo uses Postgres.** The SQLAlchemy models and the Alembic migration
are the same schema. Integration tests call the API through the ASGI app.
Set `TEST_DATABASE_URL` to run that suite on PostgreSQL. The recall test
loads the seed-42 CSV and asserts recall of at least 0.8, and recall of 1.0
on the five rule-backed types.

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

## Webhooks and SLA escalation

New non-suppressed alerts enqueue `alert.created` deliveries for enabled
primary receivers whose `min_severity` is met. The enqueue happens in the
same database transaction as the alert write. An open, unacknowledged alert
that stays unacked past the SLA (`critical` 15 minutes, `high` 60 minutes by
default) is marked `escalated_at` once and enqueues `alert.escalated` for
enabled escalation receivers.

The API process does not start a delivery loop unless
`WEBHOOK_WORKER_IN_PROCESS=true`. `python -m detector.webhook_worker` is the
separate process. Kafka stays off unless `KAFKA_ENABLED=true`. Target URLs
must be http(s). Loopback, private, and link-local addresses are rejected
unless `WEBHOOK_ALLOW_LOCAL_URLS=true`, which is only for a local test
receiver. Nothing in this repository is deployed.

Each POST is signed with HMAC-SHA256 over `<unix_timestamp>.<raw_body>`.
Headers: `X-Detector-Timestamp`, `X-Detector-Signature: sha256=<hex>`,
`X-Detector-Delivery-Id`. The create response is the only time the secret is
returned in plaintext. Later reads show `********`.

```bash
curl -s -H "X-API-Key: demo-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "soc-primary",
    "url": "https://hooks.glassmere.example/soc/primary",
    "secret": "glassmere-hook-secret",
    "min_severity": "high",
    "tier": "primary"
  }' \
  http://localhost:8000/webhooks

curl -s -H "X-API-Key: demo-api-key" \
  http://localhost:8000/webhooks

curl -s -H "X-API-Key: demo-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "soc-escalation",
    "url": "https://hooks.glassmere.example/soc/escalation",
    "secret": "glassmere-escalation-secret",
    "min_severity": "high",
    "tier": "escalation"
  }' \
  http://localhost:8000/webhooks

curl -s -H "X-API-Key: demo-api-key" \
  -X POST http://localhost:8000/webhooks/dispatch-once

curl -s -H "X-API-Key: demo-api-key" \
  -X POST http://localhost:8000/webhooks/escalate-once

curl -s -H "X-API-Key: demo-api-key" \
  "http://localhost:8000/webhooks/deliveries?status=dead_letter"

curl -s -H "X-API-Key: demo-api-key" \
  -X POST http://localhost:8000/webhooks/deliveries/1/replay
```

`GET /metrics` adds `detector_webhook_deliveries_total`,
`detector_webhook_delivery_duration_seconds`, and
`detector_alert_escalations_total`. Schema is Alembic `0006_alert_webhooks`.

## Alert investigation and MCP

`POST /alerts/{id}/investigation` returns a schema-validated summary for one
alert: `summary`, `evidence_references`, `severity_rationale`,
`suggested_next_checks`, and provider metadata. The call is read-only. It
does not change alert status, notes, or any other stored row. The route uses
the same `X-API-Key` header as the rest of the private API.

The default provider is a **deterministic template**, not a live LLM. It
needs no API key, makes no network call, and has no usage cost. An optional
OpenAI-compatible HTTP provider is available when `INVESTIGATION_PROVIDER=openai`
and `INVESTIGATION_OPENAI_BASE_URL`, `INVESTIGATION_OPENAI_API_KEY`,
`INVESTIGATION_OPENAI_MODEL`, and `INVESTIGATION_OPENAI_TIMEOUT_SECONDS` are
set. Any HTTP, timeout, schema, or guardrail error falls back to the template.

Every collected fact gets a stable evidence id such as `evd:alert:1` or
`evd:event:12`. Output claims must cite those ids. Person identifiers are
pseudonymized before an external provider call. Log strings and analyst notes
are treated as untrusted data.

```bash
curl -s -H "X-API-Key: demo-api-key" \
  -X POST http://localhost:8000/alerts/1/investigation
```

The read-only MCP server reuses the same service layer. It exposes
`list_open_alerts`, `get_alert_evidence`, and `get_person_baseline`. There
are no write tools.

```bash
pip install -e .
export DATABASE_URL=sqlite+pysqlite:///./var/demo.db
python -m detector.investigation.mcp_server
```

Point an MCP host at that stdio process. The server reads `DATABASE_URL` and
does not require an API key. For the Docker demo database, use
`postgresql+psycopg://detector:detector@localhost:5432/detector`.

`python -m detector.investigation.evaluate` builds three synthetic alerts in
a temporary SQLite file and scores the default template. No network and no
API key. The numbers below are that command's stdout on this tree:

```
alerts=3
citation_validity_rate=1.0000
required_fact_coverage_rate=1.0000
fallback_rate=0.0000
latency_ms_mean=3.264
latency_ms_p50=1.715
latency_ms_max=6.428
```

## Access control

Private routes accept either a Bearer JWT or the existing `X-API-Key` header.
The API key is a service account with the admin role, so current demo curls
keep working. `GET /health`, `GET /metrics`, and `POST /auth/token` stay public.

Roles inherit upward: admin can call analyst and viewer routes, and analyst
can call viewer routes. The minimum role for each route lives in one table
in `detector.rbac`.

| Role | Can call |
| --- | --- |
| `viewer` | Read alerts, badge profiles, model metrics, drift, versions, patrols, suppressions, and webhook listings |
| `analyst` | Viewer routes, plus alert feedback and `POST /alerts/{id}/investigation` |
| `admin` | Analyst routes, plus ingest, retrain, suppressions writes, patrol route writes, and webhook administration |
| API key | Same as `admin` |

Synthetic demo users, local placeholders only:

| Username | Password | Role |
| --- | --- | --- |
| `viewer-demo` | `glassmere-viewer` | viewer |
| `analyst-demo` | `glassmere-analyst` | analyst |
| `admin-demo` | `glassmere-admin` | admin |

```bash
curl -s -X POST http://localhost:8000/auth/token \
  -H "Content-Type: application/json" \
  -d '{"username":"viewer-demo","password":"glassmere-viewer"}'

curl -s -H "Authorization: Bearer <access_token>" \
  "http://localhost:8000/alerts?limit=5"
```

Access tokens are HS256, expire after `JWT_TTL_SECONDS` (default 900), and
are checked for `exp`, `iat`, `aud`, and `iss`. Outside `APP_ENV=demo` or
`APP_ENV=test`, the process refuses to start with the default `JWT_SECRET`.

Rate limiting is a sliding window per principal and per client IP, stored
in process memory. This repository does not use Redis. A limited request
returns 429 with `Retry-After`. If the limiter backend raises, the request
is allowed and a warning is logged. Defaults are 300 requests per principal
and 600 per IP in 60 seconds.

Measured on this tree with SQLite and FastAPI `TestClient`, 200 `GET /alerts`
calls after a 20-request warmup:

```
pytest: 278 passed, 3 skipped
ruff check: passed
ruff format --check: passed
GET /alerts with X-API-Key: n=200 mean_ms=5.182 p50_ms=4.953 p95_ms=6.899
GET /alerts with Bearer JWT: n=200 mean_ms=6.900 p50_ms=6.786 p95_ms=8.184
POST /auth/token: n=50 mean_ms=38.680 p50_ms=35.679
in-memory limiter, IP+principal pair: n=20000 mean_us=2.429
```

`POST /auth/token` is slower because each password check runs PBKDF2-HMAC
SHA256 with 120000 iterations. The JWT mean is 1.718 ms above the API-key
mean on that run. Those figures are from one local process, not a deployed
service.

## Distributed tracing

A badge swipe can stay on one trace from the gate API, through Kafka, into scoring, the alert, and the webhook. Tracing stays off unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set. Missing or malformed `traceparent` headers are ignored, and consumption continues.

```mermaid
sequenceDiagram
  participant SAM as site-access-manager
  participant Kafka as site.gate-events
  participant Consumer as detector consumer
  participant Worker as webhook worker
  participant Jaeger
  SAM->>Kafka: publish with traceparent
  Kafka->>Consumer: kafka.consume and model.score
  Consumer->>Worker: store alert context on the delivery row
  Worker->>Jaeger: webhook.deliver
  SAM->>Jaeger: check-in spans
```

Start the `sam` profile with tracing pointed at Jaeger, then open <http://localhost:16686>:

```bash
SAM_BUILD_CONTEXT=/path/to/site-access-manager \
OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318 \
MANAGEMENT_TRACING_ENABLED=true \
OTEL_TRACES_EXPORT_ENABLED=true \
OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://jaeger:4318/v1/traces \
JAEGER_QUERY_URL=http://jaeger:16686 \
docker compose -f docker-compose.e2e.yml --profile sam up --build
```

The traced `sam-checkin` run on this tree printed:

```
SAM CHECKED_IN permit PRM-2026-10001 gate=Gate A zone=CLEANROOM person=4
Detector stored badge 4: events=1 zones=['CLEANROOM']
webhook delivered
trace_id: cfeb57456f0355d3118b2f0f0e52157c
site-access-manager: http post /api/v1/gates/check-in, trace.continue
security-log-anomaly-detector-consumer: kafka.consume, model.score
security-log-anomaly-detector-webhook: webhook.deliver, POST
model.score detector.anomaly_score=0.9877 detector.rule_hits=concurrent_use,denial_burst,first_time_sensitive_zone,impossible_travel,isolation_forest,off_hours_sensitive
```

The default compose run leaves `JAEGER_QUERY_URL` empty, so the existing swipe and check-in scripts do not query Jaeger.

### Limitations

- Jaeger all-in-one `1.76.0` in this compose file is a local process. Nothing here is deployed.
- `model.score` records the anomaly score and the rule names present in that scoring pass. It does not record badge ids or names.
- Webhook delivery restores `traceparent` stored on `webhook_deliveries`. A delivery enqueued while tracing was off has no stored context.
- Consumer and webhook workers poll PostgreSQL on a timer. Those polls can appear as short traces with only SQL spans.
- Alembic `0007` adds the webhook trace columns. JWT RBAC on main did not add a migration, so this revision stays `0007`.
- The existing non-traced e2e path still checks in `PRM-2026-10004`. The traced path checks out person `4` and checks in `PRM-2026-10001` so the CLEANROOM read can raise `off_hours_sensitive` outside staffed hours.
- Detector private routes still accept the existing `X-API-Key`. The traced e2e scripts use that key, matching the default e2e scripts on main.

## Tests and CI

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
python -m detector.evaluate
python -m detector.investigation.evaluate
```

GitHub Actions on pull requests runs ruff, pytest against PostgreSQL, and
`docker build`. The Kafka broker test is skipped in the unit job. The docker
job runs it with Testcontainers:

```bash
REQUIRE_KAFKA_INTEGRATION=true pytest tests/test_kafka_integration.py
```

## Layout

```
src/detector/            FastAPI app, models, seed, synthetic log, evaluation, Kafka consumer, webhook worker
src/detector/investigation/  evidence collection, summarizers, guardrails, MCP server, offline eval
src/detector/services/   rules, features, forest, patrol scores, alert pipeline, webhook delivery
scripts/generate_logs.py CSV generator for occupant swipes
scripts/generate_patrols.py guard shifts and planted patrol problems
scripts/e2e_after_hours_swipe.py contract-compliant swipe against the e2e stack
scripts/e2e_sam_checkin.py demo SAM check-in, then the detector badge profile
scripts/jaeger_trace.py       Jaeger query used by the traced e2e scripts
scripts/measure_drift.py PSI on seed 42 and on a repeated week, before and after a night shift
alembic/                 Postgres migrations, including drift_checks and alert webhooks
observability/           Prometheus scrape and rules, Grafana datasource and dashboard
docker-compose.e2e.yml   Kafka, detector, consumer, optional site-access-manager
tests/                   rules, patrol metrics, API, recall, feedback, migration, Kafka, PSI, drift, webhooks, investigation, MCP
```

## Limitations

- Each ingest, including a Kafka message, rebuilds open alerts from the stored log. The consumer is a separate process and connects only when `KAFKA_ENABLED` is true.
- Metrics are a time split of the synthetic log. Seed 42 plants anomalies on both sides of the cut. The holdout is the last week of that log, not a production evaluation. `python -m detector.evaluate` is the v1-versus-v2 comparison above.
- Confirmed false positives are excluded from the next IsolationForest fit. On this log that exclusion does not lower the holdout false-positive rate, and it flags two more early-shift swipes in the training window. The analyst-visible drop comes from the badge suppressions. Rules do not use the feedback. A suppression rule flags a matching alert and keeps the row. `GET /model/metrics` still counts that row.
- The model file lives on local disk for a single API process.
- The door catalog is fixed. Unknown doors are rejected rather than guessed. The site-access-manager demo gates and zone codes in the table above are part of that catalog.
- A patrol swipe proves the card was presented at a reader, not that the guard inspected the room. A zone with no reader cannot be scored.
- Access rules do not run on `person_type=guard`. See the patrol section.
- Anomaly-score PSI uses a 7-day zone-grant count. The production alert score still uses the lifetime count, and that lifetime score on the unshifted seed-42 holdout is PSI 1.241883 because the count grows with tenure (training median 5, holdout median 20). The 7-day score on that split is PSI 0.031658, status ok. Prometheus and Grafana in the compose file are local processes.
- Webhook delivery is off in the API process by default. A local receiver on loopback needs `WEBHOOK_ALLOW_LOCAL_URLS=true`. SLA escalation skips acknowledged and false-positive alerts, and an alert escalates at most once.
- Investigation summaries default to a deterministic template. They do not call a live LLM unless `INVESTIGATION_PROVIDER=openai` is set. The investigation route and the MCP tools do not change alert status.
- JWT users are a fixed synthetic table. Rate-limit counters live in the API process, so a second replica would not share them.
