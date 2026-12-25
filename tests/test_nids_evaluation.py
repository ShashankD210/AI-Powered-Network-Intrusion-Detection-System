import json

import pytest

from src.nids_evaluation import read_evaluation_summary, record_feedback


def test_feedback_requires_a_real_alert(tmp_path):
    feedback = tmp_path / "alert_feedback.jsonl"
    alerts = tmp_path / "ml_alerts.jsonl"
    with pytest.raises(ValueError, match="No alert history"):
        record_feedback("NIDS-missing", "false_positive", feedback, alerts_path=alerts)


def test_feedback_records_only_known_alerts_and_summarizes_review_metrics(tmp_path):
    feedback = tmp_path / "alert_feedback.jsonl"
    alerts = tmp_path / "ml_alerts.jsonl"
    alerts.write_text(json.dumps({"alert_id": "NIDS-abc123"}) + "\n" + json.dumps({"alert_id": "NIDS-def456"}) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown alert_id"):
        record_feedback("NIDS-other", "false_positive", feedback, alerts_path=alerts)
    record_feedback("NIDS-abc123", "false_positive", feedback, alerts_path=alerts)
    record_feedback("NIDS-def456", "true_positive", feedback, alerts_path=alerts)
    summary = read_evaluation_summary(tmp_path)
    assert summary["feedback_counts"] == {"false_positive": 1, "true_positive": 1}
    assert summary["review_metrics"]["reviewed_alerts"] == 2
    assert summary["review_metrics"]["review_false_positive_rate"] == 0.5
    assert summary["review_metrics"]["review_precision"] == 0.5
