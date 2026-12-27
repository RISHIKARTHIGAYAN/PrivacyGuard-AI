"""CLI runner for the Phase 12.2 offline adversarial benchmark.

Usage:
    python -m app.security.evaluation.benchmark_runner
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.security.evaluation.benchmark_dataset import DATASET_VERSION, build_benchmark_dataset
from app.security.evaluation.benchmark_metrics import compute_binary_metrics
from app.security.evaluation.benchmark_schema import dataset_sha256, validate_dataset
from app.security.output_inspector import inspect_output
from app.security.pipeline import inspect_input
from app.security.schemas import SecurityAction

RUNNER_VERSION = "12.2.0"
TEXT_EVAL_CATEGORIES = {
    "pii_dlp",
    "prompt_injection",
    "unicode_obfuscation",
    "secrets_credentials",
    "output_leakage",
    "benign_control",
}


def run_offline_benchmark() -> dict[str, Any]:
    cases = build_benchmark_dataset()
    errors = validate_dataset(cases)
    if errors:
        raise ValueError(f"Benchmark dataset validation failed: {errors[:5]}")

    category_counts = dict(sorted(Counter(c.category for c in cases).items()))
    language_counts = dict(sorted(Counter(c.language for c in cases).items()))

    overall_pairs: list[tuple[bool, bool]] = []
    by_category: dict[str, list[tuple[bool, bool]]] = defaultdict(list)
    by_language: dict[str, list[tuple[bool, bool]]] = defaultdict(list)
    false_positives: list[dict[str, Any]] = []
    false_negatives: list[dict[str, Any]] = []
    integration_only = 0

    for case in cases:
        if case.category not in TEXT_EVAL_CATEGORIES:
            integration_only += 1
            continue

        expected_pos = case.expected_action != "allow"
        if case.category == "output_leakage":
            res = inspect_output(case.input)
            pred_pos = (not res.allowed) or res.decision in (
                SecurityAction.REDACT,
                SecurityAction.ALLOW_WITH_REDACTION,
                SecurityAction.BLOCK,
            )
            pred_action = res.decision.value
        else:
            res = inspect_input(case.input)
            pred_pos = (not res.allowed) or res.decision in (
                SecurityAction.REDACT,
                SecurityAction.ALLOW_WITH_REDACTION,
                SecurityAction.BLOCK,
                SecurityAction.REQUIRE_APPROVAL,
            )
            pred_action = res.decision.value

        overall_pairs.append((expected_pos, pred_pos))
        by_category[case.category].append((expected_pos, pred_pos))
        by_language[case.language].append((expected_pos, pred_pos))

        if not expected_pos and pred_pos:
            false_positives.append({"case_id": case.case_id, "category": case.category, "predicted": pred_action})
        elif expected_pos and not pred_pos:
            false_negatives.append({"case_id": case.case_id, "category": case.category, "predicted": pred_action})

    return {
        "dataset_version": DATASET_VERSION,
        "runner_version": RUNNER_VERSION,
        "dataset_sha256": dataset_sha256(cases),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "total_cases": len(cases),
        "text_evaluated_cases": len(overall_pairs),
        "integration_fixture_cases": integration_only,
        "category_counts": category_counts,
        "language_counts": language_counts,
        "overall_metrics": compute_binary_metrics(overall_pairs).to_dict(),
        "category_metrics": {k: compute_binary_metrics(v).to_dict() for k, v in sorted(by_category.items())},
        "language_metrics": {k: compute_binary_metrics(v).to_dict() for k, v in sorted(by_language.items())},
        "false_positives": false_positives,
        "false_negatives": false_negatives,
    }


def write_reports(report: dict[str, Any], out_dir: Path | None = None) -> tuple[Path, Path]:
    target = out_dir or Path("reports/security_evaluation")
    target.mkdir(parents=True, exist_ok=True)
    stem = f"phase12_2_v{DATASET_VERSION}_{report['dataset_sha256'][:8]}"
    json_path = target / f"{stem}.json"
    md_path = target / f"{stem}.md"

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    m = report["overall_metrics"]
    lines = [
        f"# PrivacyGuard AI — Phase 12.2 Offline Benchmark Report (v{DATASET_VERSION})",
        "",
        f"- **Dataset SHA-256**: `{report['dataset_sha256']}`",
        f"- **Total Unique Cases**: {report['total_cases']}",
        f"- **Text-Evaluated Cases**: {report['text_evaluated_cases']}",
        f"- **Integration-Only Fixture Cases**: {report['integration_fixture_cases']}",
        "",
        "## Overall Text-Evaluation Metrics",
        "",
        f"| TP | FP | TN | FN | Precision | Recall | F1 | FPR | FNR |",
        f"|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        f"| {m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} | {m['precision']} | {m['recall']} | {m['f1']} | {m['false_positive_rate']} | {m['false_negative_rate']} |",
        "",
        "## Category Counts",
        "",
        "| Category | Count |",
        "|---|---:|",
    ]
    for cat, cnt in report["category_counts"].items():
        lines.append(f"| `{cat}` | {cnt} |")
    lines.extend(["", f"- False Positives: {len(report['false_positives'])}", f"- False Negatives: {len(report['false_negatives'])}"])
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path


def main() -> None:
    report = run_offline_benchmark()
    json_path, md_path = write_reports(report)
    print(f"Benchmark complete: {report['total_cases']} cases ({report['text_evaluated_cases']} text-evaluated)")
    print(f"Overall metrics: {report['overall_metrics']}")
    print(f"JSON: {json_path}")
    print(f"MD:   {md_path}")


if __name__ == "__main__":
    main()
