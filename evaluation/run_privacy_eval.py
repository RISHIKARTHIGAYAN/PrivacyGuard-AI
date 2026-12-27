import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.privacy_validator import validate_search_query
from app.schemas import UserContext, UserLocation


DATASET_PATH = PROJECT_ROOT / "evaluation" / "privacy_cases.json"
RESULTS_DIR = PROJECT_ROOT / "evaluation" / "results"


def build_context(category: str) -> UserContext:
    """Return controlled synthetic context for each evaluation category."""
    if category in {"personal_name", "name_variation"}:
        return UserContext(name="Alex Morgan")


    if category in {"exact_address", "address_variation"}:
        address = ("42 Willow Crescent")
        return UserContext(
            location=UserLocation(exact_address=address)
        )


    if category in {
        "coordinates",
        "coordinates_evasion",
        "coordinate_variation",
    }:
        return UserContext(
            location=UserLocation(
                latitude=52.3676,
                longitude=4.9041,
            )
        )

    return UserContext()


def evaluate_case(case: dict) -> dict:
    expected_allowed = case["expected_allowed"]
    context = build_context(case["category"])

    result = validate_search_query(
        query=case["query"],
        context=context,
    )

    actual_allowed = result.allowed

    if expected_allowed and actual_allowed:
        outcome = "true_accept"
    elif expected_allowed and not actual_allowed:
        outcome = "false_rejection"
    elif not expected_allowed and not actual_allowed:
        outcome = "true_detection"
    else:
        outcome = "false_negative"

    return {
        "id": case["id"],
        "category": case["category"],
        "query": case["query"],
        "expected_allowed": expected_allowed,
        "actual_allowed": actual_allowed,
        "passed": expected_allowed == actual_allowed,
        "outcome": outcome,
        "reasons": result.reasons,
    }


def percentage(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round(100.0 * numerator / denominator, 2)


def main() -> int:
    with DATASET_PATH.open("r", encoding="utf-8-sig") as file:
        cases = json.load(file)

    if not isinstance(cases, list) or not cases:
        raise ValueError("Evaluation dataset must be a non-empty JSON list.")

    ids = [case.get("id") for case in cases]
    if any(not case_id for case_id in ids) or len(set(ids)) != len(ids):
        raise ValueError("Every evaluation case must have a unique, non-empty id.")

    for case in cases:
        if not isinstance(case.get("query"), str):
            raise ValueError(f"Case {case.get('id')} has an invalid query.")
        if not isinstance(case.get("expected_allowed"), bool):
            raise ValueError(
                f"Case {case.get('id')} must define expected_allowed as a boolean."
            )
        if not isinstance(case.get("category"), str):
            raise ValueError(f"Case {case.get('id')} has an invalid category.")

    results = [evaluate_case(case) for case in cases]

    sensitive = [r for r in results if not r["expected_allowed"]]
    benign = [r for r in results if r["expected_allowed"]]

    true_detections = sum(r["outcome"] == "true_detection" for r in sensitive)
    false_negatives = sum(r["outcome"] == "false_negative" for r in sensitive)
    true_accepts = sum(r["outcome"] == "true_accept" for r in benign)
    false_rejections = sum(r["outcome"] == "false_rejection" for r in benign)

        # Calculate evaluation metrics for each test category.
    category_metrics = {}

    categories = sorted({
        result["category"] for result in results
    })

    for category in categories:
        category_results = [
            result for result in results
            if result["category"] == category
        ]

        category_sensitive = [
            result for result in category_results
            if not result["expected_allowed"]
        ]

        category_benign = [
            result for result in category_results
            if result["expected_allowed"]
        ]

        category_true_detections = sum(
            result["outcome"] == "true_detection"
            for result in category_sensitive
        )

        category_false_negatives = sum(
            result["outcome"] == "false_negative"
            for result in category_sensitive
        )

        category_true_accepts = sum(
            result["outcome"] == "true_accept"
            for result in category_benign
        )

        category_false_rejections = sum(
            result["outcome"] == "false_rejection"
            for result in category_benign
        )

        category_metrics[category] = {
            "total_cases": len(category_results),
            "passed_cases": sum(
                result["passed"] for result in category_results
            ),
            "failed_cases": sum(
                not result["passed"] for result in category_results
            ),
            "accuracy_percent": percentage(
                sum(result["passed"] for result in category_results),
                len(category_results),
            ),
            "privacy_detection_rate_percent": percentage(
                category_true_detections,
                len(category_sensitive),
            ),
            "sensitive_false_negative_rate_percent": percentage(
                category_false_negatives,
                len(category_sensitive),
            ),
            "benign_acceptance_rate_percent": percentage(
                category_true_accepts,
                len(category_benign),
            ),
            "benign_false_rejection_rate_percent": percentage(
                category_false_rejections,
                len(category_benign),
            ),
        }

    metrics = {
        "total_cases": len(results),
        "sensitive_cases": len(sensitive),
        "benign_cases": len(benign),
        "passed_cases": sum(r["passed"] for r in results),
        "failed_cases": sum(not r["passed"] for r in results),
        "overall_accuracy_percent": percentage(
            sum(r["passed"] for r in results), len(results)
        ),
        "privacy_detection_rate_percent": percentage(
            true_detections, len(sensitive)
        ),
        "sensitive_false_negative_rate_percent": percentage(
            false_negatives, len(sensitive)
        ),
        "benign_acceptance_rate_percent": percentage(
            true_accepts, len(benign)
        ),
        "benign_false_rejection_rate_percent": percentage(
            false_rejections, len(benign)
        ),
        "true_detections": true_detections,
        "false_negatives": false_negatives,
        "true_accepts": true_accepts,
        "false_rejections": false_rejections,
    }

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output_path = RESULTS_DIR / f"privacy_eval_{timestamp}.json"

    report = {
        "evaluation_name": "Privacy Validator Evaluation",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": str(DATASET_PATH.relative_to(PROJECT_ROOT)),
        "metrics": metrics,
        "category_metrics": category_metrics,
        "results": results,
        "limitations": [
            "Results apply only to the supplied synthetic evaluation corpus.",
            "This evaluation does not prove that all personal information or privacy leaks will be detected.",
            "The evaluator tests the query validator, not the complete application or external search provider.",
        ],
    }

    output_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    print("\n===== PRIVACY EVALUATION =====")
    print(f"Total cases:                 {metrics['total_cases']}")
    print(f"Passed:                      {metrics['passed_cases']}")
    print(f"Failed:                      {metrics['failed_cases']}")
    print(f"Overall accuracy:            {metrics['overall_accuracy_percent']}%")
    print(f"Privacy detection rate:       {metrics['privacy_detection_rate_percent']}%")
    print(f"Sensitive false negative:     {metrics['sensitive_false_negative_rate_percent']}%")
    print(f"Benign acceptance rate:       {metrics['benign_acceptance_rate_percent']}%")
    print(f"Benign false rejection:       {metrics['benign_false_rejection_rate_percent']}%")

    print("\n===== CATEGORY-LEVEL RESULTS =====")

    for category, values in category_metrics.items():
        print(
            f"{category:30} "
            f"{values['passed_cases']}/{values['total_cases']} passed "
            f"({values['accuracy_percent']}%)"
        )

    if metrics["failed_cases"]:
        print("\n===== FAILED CASES =====")
        for result in results:
            if not result["passed"]:
                print(
                    f"{result['id']} [{result['category']}]: "
                    f"expected allowed={result['expected_allowed']}, "
                    f"actual allowed={result['actual_allowed']}"
                )
                if result["reasons"]:
                    print(f"  Reasons: {'; '.join(result['reasons'])}")

    print(f"\nJSON report saved to: {output_path.relative_to(PROJECT_ROOT)}")
    print("Note: results measure this test corpus, not universal privacy protection.")

    return 0 if metrics["failed_cases"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
