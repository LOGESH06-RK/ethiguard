from __future__ import annotations

from typing import Any, Dict, List

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


def compute_classification_metrics(
    y_true: List[Any] | np.ndarray,
    y_pred: List[Any] | np.ndarray,
    labels: List[Any],
) -> Dict[str, Any]:
    acc = float(accuracy_score(y_true, y_pred))
    average_mode = "binary" if len(labels) == 2 and set(labels) == {0, 1} else "weighted"
    prec = float(precision_score(y_true, y_pred, average=average_mode, zero_division=0))
    rec = float(recall_score(y_true, y_pred, average=average_mode, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, average=average_mode, zero_division=0))
    cm = confusion_matrix(y_true, y_pred, labels=labels).tolist()
    return {
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "confusion_matrix": cm,
        "labels": [str(lb) for lb in labels],
    }
