"""Load the fixed synthetic log, fit the forest, and write alerts.

Used by process startup when SEED_ON_STARTUP is true. Safe to call again:
a database that already has events is left in place, and a missing model
file is trained from those events.
"""

from __future__ import annotations

import logging

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from detector.config import get_settings
from detector.models import Alert, Event, PatrolShift
from detector.patrol_synthetic import install_patrol_demo
from detector.services.ingest import insert_frame
from detector.services.model import fit_bundle, load_bundle, save_bundle
from detector.services.patrol import sync_patrols
from detector.services.pipeline import events_frame, model_events, sync_alerts
from detector.synthetic import generate_events, summarize

logger = logging.getLogger(__name__)


def ensure_demo_data(session: Session) -> None:
    settings = get_settings()
    event_count = session.scalar(select(func.count()).select_from(Event)) or 0
    if event_count == 0:
        frame = generate_events(settings.synthetic_seed)
        inserted = insert_frame(session, frame, source="seed")
        session.flush()
        logger.info("seeded %s synthetic events\n%s", inserted, summarize(frame))
        event_count = inserted

    install_patrol_demo(session, analyze=False)

    trained_now = False
    occupants = model_events(
        list(session.scalars(select(Event).order_by(Event.occurred_at, Event.id)))
    )
    if load_bundle() is None and len(occupants) >= settings.min_train_events:
        save_bundle(fit_bundle(events_frame(occupants)))
        trained_now = True
        logger.info("trained isolation forest on %s events", len(occupants))

    alert_count = session.scalar(select(func.count()).select_from(Alert)) or 0
    if trained_now or alert_count == 0:
        created = sync_alerts(session)
        logger.info("detection created %s alerts", created)

    unscored = (
        session.scalar(
            select(func.count()).select_from(PatrolShift).where(PatrolShift.score.is_(None))
        )
        or 0
    )
    if unscored:
        logger.info("patrol analysis created %s alerts", sync_patrols(session))
