# Badge log anomaly detector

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

The campus, badges, and logs are synthetic. Nothing in this repository is deployed,
and the metrics below are an in-sample check on the generated log, not a claim
about a live building.

## Architecture

```mermaid
flowchart LR
  subgraph ingest [Ingest]
    JSON[POST /events]
    CSV[POST /events/upload]
  end
  DB[(PostgreSQL)]
  Rules[Rule engine]
  Features[Per-swipe features]
  Forest[IsolationForest]
  Alerts[Alerts]
  Analyst[Analyst]

  JSON --> DB
  CSV --> DB
  DB --> Rules
  DB --> Features --> Forest
  Rules --> Alerts
  Forest --> Alerts
  Alerts --> DB
  Analyst -->|acknowledge or false positive| Alerts
```

Glassmere Campus is a fictional site plan: ten doors, coordinates in meters, and a
brisk indoor pace of 3 m/s. Rules use that plan. The forest never sees the planted
labels.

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
```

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

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Process and database status |
| POST | `/events` | One event, a JSON array, or `{"events": [...]}` |
| POST | `/events/upload` | CSV upload |
| GET | `/alerts` | Filter by severity, zone, site-local date, status; paginate |
| GET | `/alerts/{id}` | One alert |
| PATCH | `/alerts/{id}` | Acknowledge, or mark false positive with a note |
| GET | `/badges/{id}/profile` | Hours, zones, denial rate, open alerts |
| POST | `/model/train` | Fit the forest on stored events and rescore |
| GET | `/model/metrics` | Precision, recall, F1 against planted labels |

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

This is a real response from the seeded detector. `EMP-001` is an office badge.
It has no grant for the Isolation Suite, and the swipe is at 02:14 local time.
The alert score is the higher of the rule score and the forest score.

```json
{
  "id": 22,
  "badge_id": "EMP-001",
  "zone": "Isolation Suite",
  "door_id": "HC-C1",
  "zone_sensitivity": "critical",
  "severity": "critical",
  "score": 0.96,
  "reasons": [
    "Granted entry to Isolation Suite (critical sensitivity) at 2026-01-21 02:14 America/Chicago, outside staffed hours (06:00-20:00 America/Chicago).",
    "First granted access to Isolation Suite (critical sensitivity) for badge EMP-001 at 2026-01-21 02:14 America/Chicago. 36 earlier swipes, none of them a grant for this zone.",
    "IsolationForest agrees with score 0.78: local hour 02:00 is outside the usual 07:00-18:00 movement (training median hour 10); the badge has no earlier grant for this sensitive zone in the loaded history."
  ],
  "detectors": [
    "off_hours_sensitive",
    "first_time_sensitive_zone",
    "isolation_forest"
  ],
  "event_ids": [1695],
  "occurred_at": "2026-01-21T08:14:00Z",
  "status": "open",
  "note": null
}
```

## Measured metrics

Computed on the seed-42 log after `POST /model/train`: 2,144 events, 46 badges,
118 planted anomalous events, 48 alerts.

| | |
| --- | --- |
| Precision | 1.0 |
| Recall | 0.9153 |
| F1 | 0.9558 |
| True positives | 108 |
| False positives | 0 |
| False negatives | 10 |

Recall by planted type:

| Type | Planted | Detected | Recall |
| --- | ---: | ---: | ---: |
| off_hours | 12 | 12 | 1.0 |
| impossible_travel | 20 | 20 | 1.0 |
| denial_burst | 48 | 48 | 1.0 |
| concurrent_use | 20 | 20 | 1.0 |
| first_time_zone | 8 | 8 | 1.0 |
| odd_hour | 6 | 0 | 0.0 |
| weekend_access | 4 | 0 | 0.0 |

An event counts as detected when its id is on any alert. The ten misses are
described under design decisions. The forest is fit on these same events, so
this is an in-sample recovery check. `GET /model/metrics` repeats that caveat
in `evaluation_note`.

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

**What the model did not catch.** Six planted swipes are a workshop grant at
19:40. That is inside the staffed window, the zone is medium, and those badges
already use the workshop, so no rule fires. Hour 19 sits next to ordinary
departures, and the forest spends its anomaly budget on night entries, bursts,
and impossible speeds, so it does not flag them either. Four more are Saturday
morning grants at a badge's normal door. Weekday is a feature, and those four
points are unusual, but they rank as less anomalous than the gross attacks, so
they stay on the inlier side of the forest boundary. A weekend rule was not
added: "off hours" in this service means the clock, not the day of the week.

**False positives.** `PATCH /alerts/{id}` with `status: false_positive` requires
a note. The row is kept. The next detection run matches it by a fingerprint of
badge, rule names, and event ids, and does not open a second alert. Notes are
not fed back into training. That loop is analyst memory, not automatic
retraining. Single misreads are also damped in the feature builder: the
trailing-hour denial rate is capped at 0.2 until five denials are present, so
one bad tap does not outrank a burst.

**Labels are not features.** `planted_anomaly` and `anomaly_type` exist so the
metrics endpoint can score the detector. The rule functions and the forest
matrix do not read them.

**Tests use SQLite. The demo uses Postgres.** The SQLAlchemy models and the
Alembic migration are the same schema. Integration tests call the API through
the ASGI app. The recall test loads the seed-42 CSV and asserts recall of at
least 0.8, and recall of 1.0 on the five rule-backed types.

## Tests and CI

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
```

GitHub Actions on pull requests runs ruff, pytest, and `docker build`.

## Layout

```
src/detector/            FastAPI app, models, seed, synthetic log
src/detector/services/   rules, features, forest, alert pipeline
scripts/generate_logs.py CSV generator
alembic/                 Postgres migration
tests/                   rules, features, API, recall, migration
```

## Limitations

- Detection rebuilds alerts from the stored log. It is not a streaming consumer.
- Metrics are in-sample on a synthetic month, not a held-out or production evaluation.
- False-positive notes do not update the model.
- The model file lives on local disk for a single API process.
- The door catalog is fixed. Unknown doors are rejected rather than guessed.
