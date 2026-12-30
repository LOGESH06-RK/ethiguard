from __future__ import annotations

import json
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status

from app.ai_engine.prediction.predictor import get_evaluation_report, predict_code_snippet
from app.database.session import db_session
from app.schemas.api_schemas import AIPredictRequest
from app.security.auth import get_current_user

router = APIRouter(prefix="/ai", tags=["AI Engine"])


@router.get("/status")
def ai_status(current_user: dict = Depends(get_current_user)) -> Dict[str, Any]:
    with db_session() as conn:
        rows = conn.execute("SELECT * FROM ai_model_metadata ORDER BY task ASC").fetchall()

    models = []
    for row in rows:
        d = dict(row)
        d["confusion_matrix"] = json.loads(d.pop("confusion_matrix_json", "[]") or "[]")
        d["classes"] = json.loads(d.pop("classes_json", "[]") or "[]")
        models.append(d)

    eval_report = get_evaluation_report()
    return {
        "trained": bool(eval_report.get("trained") and len(models) > 0),
        "version": eval_report.get("version"),
        "dataset_name": eval_report.get("dataset_name"),
        "dataset_notes": eval_report.get("dataset_notes"),
        "total_unique_samples": eval_report.get("total_unique_samples"),
        "train_samples": eval_report.get("train_samples"),
        "test_samples": eval_report.get("test_samples"),
        "trained_at": eval_report.get("trained_at"),
        "tensorflow_status": eval_report.get("tensorflow_status"),
        "comparison": eval_report.get("comparison"),
        "models": models,
    }


@router.post("/predict")
def ai_predict(
    payload: AIPredictRequest,
    current_user: dict = Depends(get_current_user),
) -> Dict[str, Any]:
    result = predict_code_snippet(payload.code_snippet)
    if not result.get("available"):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=result.get("error", "AI model unavailable."),
        )
    return result
