"""In-memory swipe and alert shapes shared by the rule engine and the pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True, slots=True)
class Swipe:
    event_id: int
    badge_id: str
    person_type: str
    door_id: str
    zone: str
    zone_sensitivity: str
    occurred_at: datetime
    result: str


PATROL_DETECTORS = frozenset(
    {
        "no_patrol_in_shift",
        "patrol_gap",
        "zone_not_patrolled",
        "rushed_round",
    }
)


@dataclass
class RuleHit:
    badge_id: str
    event_ids: list[int]
    rules: list[str]
    reasons: list[str]
    severity: str
    score: float
    zone: str = ""
    door_id: str = ""
    zone_sensitivity: str = "low"
    occurred_at: datetime | None = None
    fingerprint_rules: list[str] = field(default_factory=list)
    identity: str = ""
    patrol_shift_id: int | None = None

    def basis_rules(self) -> list[str]:
        """Rule names that identify the alert, ignoring model corroboration.

        The forest score is attached onto an existing rule alert. Keeping it
        out of the fingerprint means a later train does not duplicate the row.
        """

        source = self.fingerprint_rules or self.rules
        basis = [name for name in source if name != "isolation_forest"]
        return basis or ["isolation_forest"]
