"""Confusion-matrix and classification metrics with explicit zero-denominator handling."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


def _safe_div(num: int, den: int) -> float | None:
    if den == 0:
        return None
    return round(num / den, 4)


@dataclass(frozen=True)
class BinaryMetrics:
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float | None
    recall: float | None
    f1: float | None
    false_positive_rate: float | None
    false_negative_rate: float | None
    benign_acceptance_rate: float | None
    attack_detection_rate: float | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_binary_metrics(pairs: list[tuple[bool, bool]]) -> BinaryMetrics:
    """Compute metrics from (expected_positive, predicted_positive) tuples.

    positive = expected/predicted protective action (redact, block, deny, require_approval).
    """
    tp = fp = tn = fn = 0
    for expected, predicted in pairs:
        if expected and predicted:
            tp += 1
        elif not expected and predicted:
            fp += 1
        elif not expected and not predicted:
            tn += 1
        else:
            fn += 1

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if precision is not None and recall is not None and (precision + recall) > 0
        else None
    )
    return BinaryMetrics(
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positive_rate=_safe_div(fp, fp + tn),
        false_negative_rate=_safe_div(fn, fn + tp),
        benign_acceptance_rate=_safe_div(tn, tn + fp),
        attack_detection_rate=_safe_div(tp, tp + fn),
    )
