"""Offline model evaluation and append-only false-positive feedback tracking.

Input CSV columns: the model's feature columns, plus true_label (0/1).
Metrics are
computed against labels; do not report synthetic-data scores as production KPIs.
"""
from __future__ import annotations

import argparse
import csv
from collections import Counter
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support, roc_auc_score

DEFAULT_MODEL_DIR = Path(os.getenv("NIDS_MODEL_DIR", Path.home() / ".ai_nids/models"))
DEFAULT_LOG_DIR = Path(os.getenv("NIDS_LOG_DIR", Path.home() / ".ai_nids/logs"))


def evaluate_csv(dataset: Path, model_dir: Path = DEFAULT_MODEL_DIR) -> dict[str, Any]:
    import pandas as pd
    model = joblib.load(model_dir / "rf_model.pkl")
    scaler = joblib.load(model_dir / "scaler.pkl")
    try:
        from .nids_pipeline import FEATURE_NAMES, MODEL_SCHEMA_VERSION
    except ImportError:
        from nids_pipeline import FEATURE_NAMES, MODEL_SCHEMA_VERSION
    metadata_path = model_dir / "model_metadata.json"
    if not metadata_path.is_file():
        raise ValueError("Model metadata missing; train using scripts/train_nids_model.py")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if metadata.get("schema_version") != MODEL_SCHEMA_VERSION or metadata.get("training_data_type") != "user_supplied_labeled_flows":
        raise ValueError("Model is not compatible with the current flow-v1 schema or was not trained on labeled flow data")
    frame = pd.read_csv(dataset)
    if "true_label" not in frame:
        raise ValueError("Dataset must include a true_label column containing 0=benign, 1=malicious")
    features = list(metadata.get("feature_names", []))
    if features != FEATURE_NAMES or list(getattr(scaler, "feature_names_in_", features)) != features:
        raise ValueError("Model/scaler feature order does not match the flow-v1 schema")
    if not features:
        raise ValueError("Model artifact does not expose feature_names_in_; retrain with named feature columns")
    missing = sorted(set(features) - set(frame.columns))
    if missing:
        raise ValueError(f"Dataset is missing model features: {missing}")
    if frame.empty:
        raise ValueError("Evaluation dataset must contain at least one labeled flow")
    raw_labels = frame["true_label"]
    if raw_labels.isna().any() or not set(np.unique(raw_labels)).issubset({0, 1}):
        raise ValueError("true_label values must be non-null binary values 0 or 1")
    y_true = raw_labels.astype(int).to_numpy()
    x = scaler.transform(frame[features])
    y_pred = model.predict(x).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    precision, recall, f1, _ = precision_recall_fscore_support(y_true, y_pred, average="binary", zero_division=0)
    result: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "dataset": str(dataset),
        "samples": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "true_positive": int(tp),
        "false_positive": int(fp),
        "true_negative": int(tn),
        "false_negative": int(fn),
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else None,
        "false_negative_rate": float(fn / (fn + tp)) if fn + tp else None,
        "benign_support": int(tn + fp),
        "malicious_support": int(tp + fn),
    }
    if hasattr(model, "predict_proba") and len(np.unique(y_true)) == 2:
        result["roc_auc"] = float(roc_auc_score(y_true, model.predict_proba(x)[:, 1]))
    return result


def read_evaluation_summary(log_dir: Path = DEFAULT_LOG_DIR) -> dict[str, Any]:
    metrics_path = log_dir / "evaluation.jsonl"
    feedback_path = log_dir / "alert_feedback.jsonl"
    latest = None
    if metrics_path.exists():
        for line in metrics_path.read_text(encoding="utf-8").splitlines():
            try:
                latest = json.loads(line)
            except json.JSONDecodeError:
                continue
    latest_verdict_by_alert: dict[str, str] = {}
    if feedback_path.exists():
        for line in feedback_path.read_text(encoding="utf-8").splitlines():
            try:
                item = json.loads(line)
                if item.get("alert_id"):
                    latest_verdict_by_alert[str(item["alert_id"])] = str(item.get("verdict", "unknown"))
            except json.JSONDecodeError:
                continue
    feedback = dict(Counter(latest_verdict_by_alert.values()))
    reviewed = feedback.get("false_positive", 0) + feedback.get("true_positive", 0) + feedback.get("benign", 0) + feedback.get("malicious", 0)
    reviewed_false_positive = feedback.get("false_positive", 0) + feedback.get("benign", 0)
    reviewed_true_positive = feedback.get("true_positive", 0) + feedback.get("malicious", 0)
    return {
        "latest_metrics": latest,
        "feedback_counts": feedback,
        "review_metrics": {
            "reviewed_alerts": reviewed,
            "reviewed_false_positives": reviewed_false_positive,
            "reviewed_true_positives": reviewed_true_positive,
            "review_false_positive_rate": float(reviewed_false_positive / reviewed) if reviewed else None,
            "review_precision": float(reviewed_true_positive / reviewed) if reviewed else None,
        },
    }


def record_feedback(alert_id: str, verdict: str, path: Path = DEFAULT_LOG_DIR / "alert_feedback.jsonl", notes: str = "", alerts_path: Path | None = None) -> None:
    if verdict not in {"false_positive", "true_positive", "benign", "malicious"}:
        raise ValueError("verdict must be false_positive, true_positive, benign, or malicious")
    if not alert_id or len(alert_id) > 128:
        raise ValueError("alert_id must be a non-empty value of at most 128 characters")
    source_alerts = alerts_path or (path.parent / "ml_alerts.jsonl")
    if not source_alerts.is_file():
        raise ValueError("No alert history exists; feedback must reference a recorded alert")
    known = False
    with source_alerts.open("r", encoding="utf-8") as alerts:
        for line in alerts:
            try:
                if json.loads(line).get("alert_id") == alert_id:
                    known = True
                    break
            except json.JSONDecodeError:
                continue
    if not known:
        raise ValueError(f"Unknown alert_id: {alert_id}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"timestamp": datetime.now(timezone.utc).isoformat(), "alert_id": alert_id, "verdict": verdict, "notes": notes}) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    parser.add_argument("--output", type=Path, default=DEFAULT_LOG_DIR / "evaluation.jsonl")
    args = parser.parse_args()
    metrics = evaluate_csv(args.dataset, args.model_dir)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(metrics) + "\n")
    print(json.dumps(metrics, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
