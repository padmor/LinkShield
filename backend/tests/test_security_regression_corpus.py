"""Regression checks for the reviewed, offline link-security corpus."""

import json
from pathlib import Path

from app.services.brand_impersonation import detect_brand_impersonation


_CORPUS_PATH = Path(__file__).parent / "fixtures" / "link_security_regression_cases.json"


def _classification_metrics(cases: list[dict[str, object]]) -> dict[str, float | int]:
    """Calculate standard binary classification metrics for reviewed cases."""
    true_positive = true_negative = false_positive = false_negative = 0

    for case in cases:
        expected_positive = bool(case["expected_brand_match"])
        detected_positive = bool(detect_brand_impersonation(str(case["host"])))
        if expected_positive and detected_positive:
            true_positive += 1
        elif expected_positive:
            false_negative += 1
        elif detected_positive:
            false_positive += 1
        else:
            true_negative += 1

    total = true_positive + true_negative + false_positive + false_negative
    precision_denominator = true_positive + false_positive
    recall_denominator = true_positive + false_negative
    specificity_denominator = true_negative + false_positive

    return {
        "total": total,
        "true_positive": true_positive,
        "true_negative": true_negative,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "accuracy": (true_positive + true_negative) / total if total else 0.0,
        "precision": true_positive / precision_denominator if precision_denominator else 0.0,
        "recall": true_positive / recall_denominator if recall_denominator else 0.0,
        "specificity": true_negative / specificity_denominator if specificity_denominator else 0.0,
    }


def test_brand_impersonation_regression_corpus_has_review_metadata():
    """Every case has a label, evidence note, source kind, and review date."""
    cases = json.loads(_CORPUS_PATH.read_text(encoding="utf-8"))

    assert len(cases) >= 35
    assert len({case["id"] for case in cases}) == len(cases)
    for case in cases:
        assert case["label"]
        assert case["source_kind"]
        assert case["evidence"]
        assert case["reviewed_at"]


def test_brand_impersonation_regression_corpus_tracks_false_positives_and_negatives():
    """Measure false positives and false negatives against the same fixed cases."""
    cases = json.loads(_CORPUS_PATH.read_text(encoding="utf-8"))
    metrics = _classification_metrics(cases)

    assert metrics["false_positives"] == 0
    assert metrics["false_negatives"] == 0
    assert metrics["accuracy"] == 1.0
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["specificity"] == 1.0


def test_metrics_calculation_counts_each_classification_outcome():
    """The evaluator reports all four confusion-matrix outcomes correctly."""
    cases = [
        {"host": "micros0ft.com", "expected_brand_match": True},
        {"host": "google.com", "expected_brand_match": False},
        {"host": "paypal.com.fake-site.net", "expected_brand_match": False},
        {"host": "weather.example.net", "expected_brand_match": True},
    ]
    metrics = _classification_metrics(cases)

    assert metrics["true_positive"] == 1
    assert metrics["true_negative"] == 1
    assert metrics["false_positive"] == 1
    assert metrics["false_negative"] == 1
    assert metrics["accuracy"] == 0.5
