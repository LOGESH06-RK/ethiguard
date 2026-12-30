from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import joblib
from scipy.sparse import csr_matrix, hstack
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler

from app.ai_engine.dataset.curated_dataset import (
    CURATED_SAMPLES,
    DATASET_NAME,
    DATASET_NOTES,
)
from app.ai_engine.evaluation.metrics import compute_classification_metrics
from app.ai_engine.preprocessing.features import (
    deduplicate_dataset,
    extract_feature_matrix,
)
from app.core.config import AI_ARTIFACTS_DIR
from app.database.init_db import init_db
from app.database.session import db_session

MODEL_VERSION = "ethiguard-sklearn-v1.0"


def _build_combined_features(
    texts_train: list[str],
    texts_test: list[str],
) -> tuple[TfidfVectorizer, StandardScaler, Any, Any]:
    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        token_pattern=r"[a-zA-Z0-9_$.]+",
        min_df=1,
        max_features=3500,
        sublinear_tf=True,
    )
    scaler = StandardScaler()

    X_tr_tfidf = vectorizer.fit_transform(texts_train)
    X_te_tfidf = vectorizer.transform(texts_test)

    X_tr_struct = scaler.fit_transform(extract_feature_matrix(texts_train))
    X_te_struct = scaler.transform(extract_feature_matrix(texts_test))

    X_tr = hstack([X_tr_tfidf, csr_matrix(X_tr_struct)]).tocsr()
    X_te = hstack([X_te_tfidf, csr_matrix(X_te_struct)]).tocsr()
    return vectorizer, scaler, X_tr, X_te


def train_all_models(persist_to_db: bool = True) -> Dict[str, Any]:
    AI_ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    unique_samples = deduplicate_dataset(CURATED_SAMPLES)
    texts = [s[0] for s in unique_samples]
    categories = [s[1] for s in unique_samples]
    binary_labels = [0 if c == "Safe" else 1 for c in categories]

    X_text_train, X_text_test, y_cat_train, y_cat_test, y_bin_train, y_bin_test = train_test_split(
        texts,
        categories,
        binary_labels,
        test_size=0.25,
        random_state=42,
        stratify=categories,
    )

    vectorizer, scaler, X_train, X_test = _build_combined_features(X_text_train, X_text_test)

    # 1. Binary vulnerability classifier (Random Forest)
    binary_clf = RandomForestClassifier(
        n_estimators=220,
        max_depth=18,
        class_weight="balanced",
        random_state=42,
    )
    binary_clf.fit(X_train, y_bin_train)
    y_bin_pred = binary_clf.predict(X_test)
    binary_metrics = compute_classification_metrics(y_bin_test, y_bin_pred, labels=[0, 1])

    # 2. Multi-class category classifier: compare LogisticRegression vs MLP neural network
    label_encoder = LabelEncoder()
    y_cat_tr_enc = label_encoder.fit_transform(y_cat_train)
    y_cat_te_enc = label_encoder.transform(y_cat_test)
    class_indices = list(range(len(label_encoder.classes_)))

    mlp_clf = MLPClassifier(
        hidden_layer_sizes=(128, 64),
        activation="relu",
        alpha=0.01,
        max_iter=500,
        random_state=42,
    )
    mlp_clf.fit(X_train, y_cat_tr_enc)
    y_mlp_pred = mlp_clf.predict(X_test)
    mlp_metrics = compute_classification_metrics(y_cat_te_enc, y_mlp_pred, labels=class_indices)
    mlp_metrics["labels"] = list(label_encoder.classes_)

    lr_clf = LogisticRegression(max_iter=600, C=3.0, random_state=42)
    lr_clf.fit(X_train, y_cat_tr_enc)
    y_lr_pred = lr_clf.predict(X_test)
    lr_metrics = compute_classification_metrics(y_cat_te_enc, y_lr_pred, labels=class_indices)
    lr_metrics["labels"] = list(label_encoder.classes_)

    # Select best multi-class model honestly by held-out F1 score
    if mlp_metrics["f1_score"] >= lr_metrics["f1_score"]:
        selected_multiclass = mlp_clf
        selected_name = "Multi-Class Vulnerability Neural Network (MLP)"
        selected_metrics = mlp_metrics
        selected_framework = "scikit-learn MLPClassifier"
    else:
        selected_multiclass = lr_clf
        selected_name = "Multi-Class Vulnerability Classifier (LogisticRegression)"
        selected_metrics = lr_metrics
        selected_framework = "scikit-learn LogisticRegression"

    binary_path = AI_ARTIFACTS_DIR / "binary_model.joblib"
    multiclass_path = AI_ARTIFACTS_DIR / "multiclass_model.joblib"
    report_path = AI_ARTIFACTS_DIR / "evaluation_report.json"

    joblib.dump(
        {
            "version": MODEL_VERSION,
            "vectorizer": vectorizer,
            "scaler": scaler,
            "model": binary_clf,
            "classes": ["Safe", "Vulnerable"],
        },
        binary_path,
    )
    joblib.dump(
        {
            "version": MODEL_VERSION,
            "vectorizer": vectorizer,
            "scaler": scaler,
            "model": selected_multiclass,
            "label_encoder": label_encoder,
            "framework": selected_framework,
        },
        multiclass_path,
    )

    trained_at = datetime.now(timezone.utc).isoformat()
    report: Dict[str, Any] = {
        "version": MODEL_VERSION,
        "dataset_name": DATASET_NAME,
        "dataset_notes": DATASET_NOTES,
        "total_unique_samples": len(unique_samples),
        "train_samples": len(X_text_train),
        "test_samples": len(X_text_test),
        "trained_at": trained_at,
        "tensorflow_status": _check_tensorflow_status(),
        "models": [
            {
                "id": "binary-rf-v1",
                "name": "Binary Vulnerable vs Safe Classifier (RandomForest)",
                "version": MODEL_VERSION,
                "framework": "scikit-learn RandomForestClassifier",
                "task": "binary_classification",
                "artifact_path": str(binary_path.relative_to(AI_ARTIFACTS_DIR.parent.parent.parent)),
                "status": "trained",
                **binary_metrics,
            },
            {
                "id": "multiclass-selected-v1",
                "name": selected_name,
                "version": MODEL_VERSION,
                "framework": selected_framework,
                "task": "multiclass_category_classification",
                "artifact_path": str(multiclass_path.relative_to(AI_ARTIFACTS_DIR.parent.parent.parent)),
                "status": "trained",
                **selected_metrics,
            },
        ],
        "comparison": {
            "mlp_weighted_f1": mlp_metrics["f1_score"],
            "logreg_weighted_f1": lr_metrics["f1_score"],
            "selected_multiclass": selected_framework,
        },
    }
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if persist_to_db:
        init_db()
        with db_session() as conn:
            conn.execute("DELETE FROM ai_model_metadata")
            for m in report["models"]:
                conn.execute(
                    """
                    INSERT INTO ai_model_metadata (
                        id, name, version, framework, task, dataset_name, dataset_notes,
                        train_samples, test_samples, accuracy, precision_score, recall_score,
                        f1_score, confusion_matrix_json, classes_json, artifact_path, status, trained_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        m["id"] or uuid.uuid4().hex,
                        m["name"],
                        m["version"],
                        m["framework"],
                        m["task"],
                        DATASET_NAME,
                        DATASET_NOTES,
                        report["train_samples"],
                        report["test_samples"],
                        m["accuracy"],
                        m["precision"],
                        m["recall"],
                        m["f1_score"],
                        json.dumps(m["confusion_matrix"]),
                        json.dumps(m["labels"]),
                        m["artifact_path"],
                        m["status"],
                        trained_at,
                    ),
                )

    return report


def _check_tensorflow_status() -> str:
    try:
        import tensorflow as tf  # type: ignore

        return f"installed ({tf.__version__})"
    except ImportError:
        return "not installed (optional; train_tensorflow.py provided for Python 3.10–3.12)"


if __name__ == "__main__":
    result = train_all_models(persist_to_db=True)
    print(json.dumps(result, indent=2))
