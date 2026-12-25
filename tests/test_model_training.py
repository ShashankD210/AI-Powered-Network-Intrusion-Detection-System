import numpy as np
import pandas as pd

from scripts.train_nids_model import train
from src.nids_pipeline import FEATURE_NAMES, MODEL_SCHEMA_VERSION, ModelBundle
from src.nids_evaluation import evaluate_csv


def test_labeled_flow_training_produces_loadable_versioned_model(tmp_path):
    rng = np.random.default_rng(7)
    rows = 60
    frame = pd.DataFrame(rng.normal(size=(rows, len(FEATURE_NAMES))), columns=FEATURE_NAMES)
    frame["src_bytes"] = np.linspace(1, 10000, rows)
    frame["true_label"] = [0] * 30 + [1] * 30
    dataset = tmp_path / "labeled-flows.csv"
    frame.to_csv(dataset, index=False)

    metrics = train(dataset, tmp_path / "models")
    assert metrics["samples"] == rows
    assert metrics["schema_version"] == MODEL_SCHEMA_VERSION
    assert metrics["training_data_type"] == "user_supplied_labeled_flows"

    evaluation = evaluate_csv(dataset, tmp_path / "models")
    assert "false_positive_rate" in evaluation
    assert "false_negative_rate" in evaluation
    assert evaluation["benign_support"] + evaluation["malicious_support"] == evaluation["samples"]
    assert "false_negative_rate" in metrics
    assert metrics["benign_test_samples"] + metrics["malicious_test_samples"] == metrics["test_samples"]
    assert "roc_auc" in evaluation

    bundle = ModelBundle(tmp_path / "models")
    prediction, confidence = bundle.predict({name: 0.0 for name in FEATURE_NAMES})
    assert prediction in {0, 1}
    assert 0.0 <= confidence <= 1.0
