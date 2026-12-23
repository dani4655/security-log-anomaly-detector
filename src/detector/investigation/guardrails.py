"""Citation checks, identifier pseudonymization, and untrusted-data wrapping."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from detector.investigation.schemas import EvidenceBundle, InvestigationDraft
from detector.site import DOORS, SITE_NAME

EVIDENCE_ID_PATTERN = re.compile(r"evd:[a-z]+:[A-Za-z0-9_:-]+")
BADGE_ID_PATTERN = re.compile(r"\b[A-Z]{2,5}-[A-Za-z0-9]+\b")
PERSON_NAME_PATTERN = re.compile(r"\b([A-Z][a-z]+(?:\s+[A-Z][a-z]+)+)\b")
UNTRUSTED_OPEN = "<<<UNTRUSTED_DATA>>>"
UNTRUSTED_CLOSE = "<<<END_UNTRUSTED_DATA>>>"
_PLACE_PHRASES = frozenset(
    {
        SITE_NAME,
        *(door.zone for door in DOORS.values()),
        "America Chicago",
        "Isolation Forest",
    }
)
_PLACE_WORDS = frozenset(
    word for phrase in _PLACE_PHRASES for word in phrase.replace("-", " ").split()
)


class GuardrailError(ValueError):
    """Raised when a draft cites unknown evidence or breaks the output contract."""


def extract_evidence_ids(text: str) -> list[str]:
    return EVIDENCE_ID_PATTERN.findall(text)


def cited_ids(draft: InvestigationDraft) -> set[str]:
    found: set[str] = set()
    for text in _claim_texts(draft):
        found.update(extract_evidence_ids(text))
    for reference in draft.evidence_references:
        found.add(reference.evidence_id)
        found.update(extract_evidence_ids(reference.claim))
    return found


def validate_citations(draft: InvestigationDraft, bundle: EvidenceBundle) -> None:
    """Reject drafts that omit citations or invent evidence IDs."""

    known = bundle.ids()
    unknown = sorted(cited_ids(draft) - known)
    if unknown:
        raise GuardrailError(f"Unknown evidence ids: {', '.join(unknown)}")
    _require_citation(draft.summary, "summary")
    _require_citation(draft.severity_rationale, "severity_rationale")
    for index, check in enumerate(draft.suggested_next_checks):
        _require_citation(check, f"suggested_next_checks[{index}]")
    for index, reference in enumerate(draft.evidence_references):
        if reference.evidence_id not in known:
            raise GuardrailError(
                f"evidence_references[{index}] cites unknown id {reference.evidence_id}"
            )
        if reference.evidence_id not in extract_evidence_ids(reference.claim):
            raise GuardrailError(
                f"evidence_references[{index}] claim must cite {reference.evidence_id}"
            )


def wrap_untrusted(text: str) -> str:
    """Fence untrusted log or note text so delimiters cannot break out."""

    cleaned = text.replace(UNTRUSTED_OPEN, "[untrusted-open]").replace(
        UNTRUSTED_CLOSE, "[untrusted-close]"
    )
    return f"{UNTRUSTED_OPEN}\n{cleaned}\n{UNTRUSTED_CLOSE}"


def collect_identifiers(bundle: EvidenceBundle) -> list[str]:
    found: set[str] = {bundle.badge_id}
    for item in bundle.items:
        found.update(_identifiers_in(item.payload))
        found.update(_identifiers_in(item.summary))
    return sorted(found, key=lambda value: (-len(value), value))


def build_pseudonym_map(identifiers: Iterable[str]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for index, identifier in enumerate(identifiers, start=1):
        mapping[identifier] = f"PERSON-{index:03d}"
    return mapping


def pseudonymize_text(text: str, mapping: dict[str, str]) -> str:
    result = text
    for original, pseudonym in sorted(mapping.items(), key=lambda item: -len(item[0])):
        result = result.replace(original, pseudonym)
    return result


def restore_text(text: str, mapping: dict[str, str]) -> str:
    reverse = {pseudonym: original for original, pseudonym in mapping.items()}
    return pseudonymize_text(text, reverse)


def pseudonymize_value(value: Any, mapping: dict[str, str]) -> Any:
    if isinstance(value, str):
        return pseudonymize_text(value, mapping)
    if isinstance(value, list):
        return [pseudonymize_value(item, mapping) for item in value]
    if isinstance(value, dict):
        return {key: pseudonymize_value(item, mapping) for key, item in value.items()}
    return value


def restore_value(value: Any, mapping: dict[str, str]) -> Any:
    reverse = {pseudonym: original for original, pseudonym in mapping.items()}
    return pseudonymize_value(value, reverse)


def pseudonymize_bundle(bundle: EvidenceBundle) -> tuple[EvidenceBundle, dict[str, str]]:
    mapping = build_pseudonym_map(collect_identifiers(bundle))
    payload = pseudonymize_value(bundle.model_dump(), mapping)
    return EvidenceBundle.model_validate(payload), mapping


def restore_draft(draft: InvestigationDraft, mapping: dict[str, str]) -> InvestigationDraft:
    return InvestigationDraft.model_validate(restore_value(draft.model_dump(), mapping))


def _claim_texts(draft: InvestigationDraft) -> list[str]:
    return [draft.summary, draft.severity_rationale, *draft.suggested_next_checks]


def _require_citation(text: str, field: str) -> None:
    if not extract_evidence_ids(text):
        raise GuardrailError(f"{field} must cite at least one evidence id")


def _identifiers_in(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, str):
        found.update(BADGE_ID_PATTERN.findall(value))
        found.update(_person_names_in(value))
        return found
    if isinstance(value, list):
        for item in value:
            found.update(_identifiers_in(item))
        return found
    if isinstance(value, dict):
        for key, item in value.items():
            if (
                key in {"badge_id", "created_by", "person_name", "user_id", "employee_id"}
                and isinstance(item, str)
                and item.strip()
            ):
                found.add(item.strip())
            found.update(_identifiers_in(item))
        return found
    return found


def _person_names_in(text: str) -> set[str]:
    names: set[str] = set()
    for match in PERSON_NAME_PATTERN.findall(text):
        words = match.split()
        if match in _PLACE_PHRASES:
            continue
        if all(word in _PLACE_WORDS for word in words):
            continue
        names.add(match)
    return names
