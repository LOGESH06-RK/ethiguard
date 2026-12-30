"""
Optional Deep Learning Trainer (TensorFlow / Keras BiLSTM).

Use in a Python 3.10–3.12 virtual environment with TensorFlow installed:
    pip install tensorflow>=2.16.0 scikit-learn numpy
    python -m app.ai_engine.training.train_tensorflow

On Python 3.14 where TensorFlow wheels are not yet installed, ETHIGUARD uses
the trained Scikit-learn RandomForest + MLP Neural Network pipeline honestly.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from app.ai_engine.dataset.curated_dataset import CURATED_SAMPLES
from app.ai_engine.evaluation.metrics import compute_classification_metrics
from app.ai_engine.preprocessing.features import deduplicate_dataset
from app.core.config import AI_ARTIFACTS_DIR


def main() -> int:
    try:
        import numpy as np
        import tensorflow as tf  # type: ignore
        from tensorflow.keras import layers, models  # type: ignore
    except ImportError:
        print(
            "TensorFlow is not installed in this Python environment. "
            "Run this script in a Python 3.10–3.12 venv with `tensorflow>=2.16.0`.",
            file=sys.stderr,
        )
        return 1

    samples = deduplicate_dataset(CURATED_SAMPLES)
    texts = [s[0] for s in samples]
    labels = [s[1] for s in samples]

    enc = LabelEncoder()
    y = enc.fit_transform(labels)

    X_train, X_test, y_train, y_test = train_test_split(
        texts, y, test_size=0.25, random_state=42, stratify=y
    )

    vectorizer = layers.TextVectorization(max_tokens=4000, output_sequence_length=80)
    vectorizer.adapt(X_train)

    model = models.Sequential([
        vectorizer,
        layers.Embedding(input_dim=4000, output_dim=64, mask_zero=True),
        layers.Bidirectional(layers.LSTM(48, dropout=0.2)),
        layers.Dense(64, activation="relu"),
        layers.Dropout(0.3),
        layers.Dense(len(enc.classes_), activation="softmax"),
    ])
    model.compile(optimizer="adam", loss="sparse_categorical_crossentropy", metrics=["accuracy"])
    model.fit(np.array(X_train), np.array(y_train), epochs=25, batch_size=16, validation_split=0.15, verbose=1)

    probs = model.predict(np.array(X_test))
    preds = probs.argmax(axis=1)
    metrics = compute_classification_metrics(y_test, preds, labels=list(range(len(enc.classes_))))
    metrics["labels"] = list(enc.classes_)

    AI_ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    out_model = AI_ARTIFACTS_DIR / "bilstm_vuln_model.keras"
    model.save(out_model)
    (AI_ARTIFACTS_DIR / "tensorflow_evaluation.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"Saved TensorFlow BiLSTM model to {out_model}")
    print(json.dumps(metrics, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
