from __future__ import annotations

import json
import threading
from typing import Any, Dict, List, Optional

import joblib
from scipy.sparse import csr_matrix, hstack

from app.ai_engine.preprocessing.features import (
    clean_code_text,
    explain_supporting_features,
    extract_feature_matrix,
)
from app.core.config import AI_ARTIFACTS_DIR

_lock = threading.Lock()
_binary_bundle: Optional[Dict[str, Any]] = None
_multiclass_bundle: Optional[Dict[str, Any]] = None


def _load_bundles() -> tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    global _binary_bundle, _multiclass_bundle
    with _lock:
        bin_path = AI_ARTIFACTS_DIR / "binary_model.joblib"
        mc_path = AI_ARTIFACTS_DIR / "multiclass_model.joblib"
        if _binary_bundle is None and bin_path.exists():
            _binary_bundle = joblib.load(bin_path)
        if _multiclass_bundle is None and mc_path.exists():
            _multiclass_bundle = joblib.load(mc_path)
    return _binary_bundle, _multiclass_bundle


def is_model_ready() -> bool:
    bin_b, mc_b = _load_bundles()
    return bin_b is not None and mc_b is not None


def get_model_version() -> Optional[str]:
    bin_b, _ = _load_bundles()
    return bin_b.get("version") if bin_b else None


def get_evaluation_report() -> Dict[str, Any]:
    report_path = AI_ARTIFACTS_DIR / "evaluation_report.json"
    if not report_path.exists():
        return {"trained": False, "models": []}
    data = json.loads(report_path.read_text(encoding="utf-8"))
    data["trained"] = True
    return data


def predict_code_snippet(code_snippet: str) -> Dict[str, Any]:
    bin_b, mc_b = _load_bundles()
    if bin_b is None or mc_b is None:
        return {
            "available": False,
            "error": "AI models are not trained yet. Run `python -m app.ai_engine.training.train_sklearn`.",
        }

    cleaned = clean_code_text(code_snippet)
    if not cleaned:
        return {"available": True, "predicted_category": "Safe", "is_vulnerable": False, "confidence": 0.0, "evidence": []}

    vectorizer = bin_b["vectorizer"]
    scaler = bin_b["scaler"]
    X_tfidf = vectorizer.transform([cleaned])
    X_struct = scaler.transform(extract_feature_matrix([cleaned]))
    X = hstack([X_tfidf, csr_matrix(X_struct)]).tocsr()

    bin_probs = bin_b["model"].predict_proba(X)[0]
    vuln_prob = float(bin_probs[1]) if len(bin_probs) > 1 else float(bin_probs[0])

    mc_probs = mc_b["model"].predict_proba(X)[0]
    best_idx = int(mc_probs.argmax())
    mc_classes: List[str] = list(mc_b["label_encoder"].classes_)
    predicted_category = mc_classes[best_idx]
    category_conf = float(mc_probs[best_idx])

    top_indices = mc_probs.argsort()[::-1][:3]
    top_candidates = [
        {"category": mc_classes[int(i)], "probability": round(float(mc_probs[int(i)]), 4)}
        for i in top_indices
    ]

    is_vuln = (predicted_category != "Safe" and category_conf >= 0.45) or vuln_prob >= 0.62
    if not is_vuln and predicted_category != "Safe":
        effective_category = "Safe"
        effective_confidence = round(1.0 - vuln_prob, 4)
    else:
        effective_category = predicted_category
        effective_confidence = round(max(category_conf, vuln_prob) if is_vuln else (1.0 - vuln_prob), 4)

    return {
        "available": True,
        "is_vulnerable": bool(is_vuln),
        "predicted_category": effective_category,
        "binary_vulnerable_probability": round(vuln_prob, 4),
        "category_confidence": round(category_conf, 4),
        "confidence": effective_confidence,
        "top_candidates": top_candidates,
        "supporting_features": explain_supporting_features(cleaned),
        "model_version": bin_b.get("version"),
        "detection_method": f"AI Hybrid ({mc_b.get('framework', 'scikit-learn')})",
    }
