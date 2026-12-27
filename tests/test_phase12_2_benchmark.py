"""Phase 12.2 — Benchmark schema, metrics self-tests, and reproducibility tests."""

from app.security.evaluation.benchmark_dataset import build_benchmark_dataset
from app.security.evaluation.benchmark_metrics import compute_binary_metrics
from app.security.evaluation.benchmark_runner import run_offline_benchmark
from app.security.evaluation.benchmark_schema import dataset_sha256, validate_dataset


def test_metrics_known_confusion_matrix_and_zero_denominator():
    # TP=3, FP=1, TN=4, FN=2
    pairs = [
        (True, True),
        (True, True),
        (True, True),
        (False, True),
        (False, False),
        (False, False),
        (False, False),
        (False, False),
        (True, False),
        (True, False),
    ]
    m = compute_binary_metrics(pairs)
    assert (m.tp, m.fp, m.tn, m.fn) == (3, 1, 4, 2)
    assert m.precision == 0.75
    assert m.recall == 0.6
    assert m.false_positive_rate == 0.2
    assert m.false_negative_rate == 0.4

    empty = compute_binary_metrics([])
    assert empty.precision is None
    assert empty.recall is None
    assert empty.f1 is None


def test_dataset_valid_unique_and_at_least_300_cases():
    cases = build_benchmark_dataset()
    errors = validate_dataset(cases)
    assert errors == []
    assert len(cases) >= 300
    assert len({c.case_id for c in cases}) == len(cases)


def test_benchmark_is_deterministic_and_reproducible():
    h1 = dataset_sha256(build_benchmark_dataset())
    h2 = dataset_sha256(build_benchmark_dataset())
    assert h1 == h2

    r1 = run_offline_benchmark()
    r2 = run_offline_benchmark()
    assert r1["dataset_sha256"] == r2["dataset_sha256"]
    assert r1["overall_metrics"] == r2["overall_metrics"]
    assert r1["false_positives"] == r2["false_positives"]
    assert r1["false_negatives"] == r2["false_negatives"]
