"""Regression checks for the reviewed, offline link-security corpus."""

import json
from pathlib import Path

from app.services.brand_impersonation import detect_brand_impersonation


_CORPUS_PATH = Path(__file__).parent / "fixtures" / "link_security_regression_cases.json"


def test_brand_impersonation_regression_corpus_has_review_metadata():
    """Every case has a label, evidence note, source kind, and review date."""
    cases = json.loads(_CORPUS_PATH.read_text(encoding="utf-8"))

    assert len(cases) >= 8
    assert len({case["id"] for case in cases}) == len(cases)
    for case in cases:
        assert case["label"]
        assert case["source_kind"]
        assert case["evidence"]
        assert case["reviewed_at"]


def test_brand_impersonation_regression_corpus_tracks_false_positives_and_negatives():
    """Measure false positives and false negatives against the same fixed cases."""
    cases = json.loads(_CORPUS_PATH.read_text(encoding="utf-8"))
    false_positives = []
    false_negatives = []

    for case in cases:
        detected = bool(detect_brand_impersonation(case["host"]))
        if detected and not case["expected_brand_match"]:
            false_positives.append(case["id"])
        elif not detected and case["expected_brand_match"]:
            false_negatives.append(case["id"])

    assert false_positives == []
    assert false_negatives == []
