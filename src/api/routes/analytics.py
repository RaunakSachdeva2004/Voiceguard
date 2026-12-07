"""Analytics and performance monitoring API routes."""

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends

from src.api.routes.evaluations import get_evaluation_service
from src.api.security import require_api_auth
from src.services.evaluation_service import EvaluationService

router = APIRouter(
    prefix="/api/v1/analytics",
    tags=["Analytics"],
    dependencies=[Depends(require_api_auth)],
)


def _load_json_report(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


@router.get(
    "/performance",
    summary="Retrieve runtime performance metrics and latest benchmark reports",
)
def get_performance_analytics(
    service: EvaluationService = Depends(get_evaluation_service),
) -> dict[str, Any]:
    """Return actual runtime evaluation metrics and saved benchmark/load-test reports."""
    reports_dir = Path("reports")
    return {
        "runtime": service.get_performance_metrics(),
        "baseline_benchmark": _load_json_report(reports_dir / "baseline_results.json"),
        "optimized_benchmark": _load_json_report(reports_dir / "optimized_results.json"),
        "load_test": _load_json_report(reports_dir / "load_test_results.json"),
    }
