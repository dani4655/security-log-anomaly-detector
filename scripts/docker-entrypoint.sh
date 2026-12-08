#!/bin/sh
set -eu

echo "waiting for database"
python - <<'PY'
import time

from sqlalchemy import create_engine, text

from detector.config import get_settings

engine = create_engine(get_settings().database_url, connect_args={"connect_timeout": 3})
last_error: Exception | None = None
for attempt in range(30):
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        print("database is ready", flush=True)
        break
    except Exception as exc:
        last_error = exc
        print(f"database not ready ({attempt + 1}/30): {exc}", flush=True)
        time.sleep(1)
else:
    raise SystemExit(f"database not reachable: {last_error}")
PY

echo "running migrations"
alembic upgrade head

echo "starting api"
exec uvicorn detector.main:app --host 0.0.0.0 --port 8000
