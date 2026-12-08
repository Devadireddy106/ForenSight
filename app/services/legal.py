"""Data-driven Indian cyber-law reference mapper (informational only)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_LEGAL_JSON_PATH = Path(__file__).with_name("legal_refs.json")


@lru_cache(maxsize=1)
def load_legal_catalog() -> dict[str, object]:
    """Load static legal_refs.json catalog from disk."""
    with _LEGAL_JSON_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def get_relevant_legal_provisions(technique_ids: list[str]) -> dict[str, object]:
    """Map detected ATT&CK technique IDs to potentially relevant Indian legal provisions."""
    catalog = load_legal_catalog()
    tech_set = {t.upper() for t in technique_ids if t}
    provisions = catalog.get("provisions", [])
    matched: list[dict[str, object]] = []

    for item in provisions:  # type: ignore[union-attr]
        rel = {str(t).upper() for t in item.get("relevant_techniques", [])}
        overlap = sorted(tech_set & rel)
        if overlap or not tech_set:
            entry = dict(item)
            entry["matched_techniques"] = overlap
            matched.append(entry)

    return {
        "disclaimer": catalog.get(
            "disclaimer",
            "Potentially relevant provisions (informational, not legal advice).",
        ),
        "provisions": matched,
    }
