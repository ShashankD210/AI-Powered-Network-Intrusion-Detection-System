import json
import logging
from pathlib import Path

from src.nids_pipeline import event_to_features, normalize_event


def test_suricata_eve_flow_maps_to_features():
    event = {
        "event_type": "flow",
        "src_ip": "10.0.0.5",
        "dest_ip": "192.0.2.10",
        "dest_port": 443,
        "proto": "TCP",
        "flow": {"age": 4.5, "bytes_toserver": 1200, "bytes_toclient": 800,
                 "pkts_toserver": 8, "pkts_toclient": 6},
    }
    features = event_to_features(event)
    assert features["duration"] == 4.5
    assert features["protocol_type"] == 1
    assert features["src_bytes"] == 1200
    assert features["dst_bytes"] == 800
    assert features["count"] == 14
    assert features["src_packets"] == 8
    assert features["dst_packets"] == 6
    assert features["dst_port"] == 443


def test_zeek_conn_event_maps_to_features():
    event = {
        "id.orig_h": "10.0.0.5", "id.resp_h": "192.0.2.10",
        "id.resp_p": 22, "proto": "tcp", "duration": 1.25,
        "orig_bytes": 90, "resp_bytes": 20, "orig_pkts": 2,
        "resp_pkts": 1, "conn_state": "S0",
    }
    normalized = normalize_event(event)
    assert normalized["src_ip"] == "10.0.0.5"
    assert normalized["dst_port"] == 22
    assert normalized["features"]["serror_rate"] == 1.0
    assert normalized["features"]["src_bytes"] == 90
    assert normalized["features"]["dst_port"] == 22
    assert normalized["features"]["serror_rate"] == 1.0


def test_invalid_numeric_values_are_safe():
    features = event_to_features({"flow": {"age": "not-a-number"}})
    assert features["duration"] == 0

def test_fixture_events_are_parsed_and_inferred(monkeypatch, tmp_path):
    import logging
    import src.nids_pipeline as pipeline

    class PositiveModel:
        model_name = "FixtureModel"
        def predict(self, features):
            assert features["src_bytes"] > 0
            return 1, 0.97

    monkeypatch.setattr(pipeline, "LOG_DIR", tmp_path)
    monkeypatch.setattr(pipeline, "SINKS", None)
    fixture = Path(__file__).parent / "fixtures" / "suricata-eve-flow.jsonl"
    events = list(pipeline.iter_suricata(fixture))
    assert len(events) == 2
    alert = pipeline.infer_event(events[0], PositiveModel(), logging.getLogger("test"))
    assert alert is not None
    assert alert["src_ip"] == "10.10.0.5"
    assert alert["confidence"] == 0.97
    assert (tmp_path / "features.jsonl").exists()
    assert (tmp_path / "ml_alerts.jsonl").exists()
    saved = json.loads((tmp_path / "ml_alerts.jsonl").read_text().splitlines()[0])
    assert saved["alert_id"].startswith("NIDS-")

def test_zeek_tsv_conn_log_fixture():
    fixture = Path(__file__).parent / "fixtures" / "zeek-conn.log"
    events = list(__import__("src.nids_pipeline", fromlist=["iter_zeek_json"]).iter_zeek_json(fixture))
    assert len(events) == 1
    features = event_to_features(events[0])
    assert features["duration"] == 4.5
    assert features["src_bytes"] == 1200
    assert features["dst_bytes"] == 800


def test_tcp_flags_are_extracted_from_suricata_flow():
    features = event_to_features({"proto": "tcp", "tcp_flags": "0x12", "dest_port": 443})
    assert features["tcp_syn"] == 1.0
    assert features["tcp_ack"] == 1.0
    assert features["service_http"] == 1.0

def test_suricata_signature_alerts_are_not_misclassified_as_ml_flows(monkeypatch, tmp_path):
    import src.nids_pipeline as pipeline

    class UnusedModel:
        def predict(self, features):
            raise AssertionError("Signature events must not be sent through the ML model")

    monkeypatch.setattr(pipeline, "LOG_DIR", tmp_path)
    monkeypatch.setattr(pipeline, "SINKS", None)
    alert = pipeline.infer_event({
        "event_type": "alert",
        "src_ip": "192.0.2.50",
        "dest_ip": "198.51.100.2",
        "dest_port": 443,
        "proto": "TCP",
        "alert": {"signature": "Test exploit signature", "severity": 1},
    }, UnusedModel(), logging.getLogger("test"))
    assert alert["source"] == "suricata_signature"
    assert alert["severity"] == "critical"
    assert alert["model"] == "Suricata signature engine"

def test_hex_tcp_flags_do_not_masquerade_as_zeek_history_letters():
    features = event_to_features({"proto": "tcp", "tcp_flags": "0x0a"})
    assert features["tcp_ack"] == 0.0
    assert features["tcp_syn"] == 1.0

def test_zeek_conn_fixture_reaches_feature_to_model_inference(monkeypatch, tmp_path):
    import src.nids_pipeline as pipeline

    class PositiveModel:
        model_name = "FixtureModel"
        def predict(self, features):
            assert features["src_packets"] == 2
            assert features["dst_packets"] == 1
            assert features["dst_port"] == 443
            return 1, 0.91

    monkeypatch.setattr(pipeline, "LOG_DIR", tmp_path)
    monkeypatch.setattr(pipeline, "SINKS", None)
    fixture = Path(__file__).parent / "fixtures" / "zeek-conn.log"
    event = next(iter(pipeline.iter_zeek_json(fixture)))
    alert = pipeline.infer_event(event, PositiveModel(), logging.getLogger("test"))
    assert alert is not None
    assert alert["source"] == "zeek"
    assert alert["confidence"] == 0.91


def test_declared_zeek_source_is_preserved_for_alerts(monkeypatch, tmp_path):
    import src.nids_pipeline as pipeline

    class PositiveModel:
        model_name = "FixtureModel"
        def predict(self, features):
            return 1, 0.95

    monkeypatch.setattr(pipeline, "LOG_DIR", tmp_path)
    monkeypatch.setattr(pipeline, "SINKS", None)
    event = {
        "source": "zeek",
        "id.orig_h": "10.0.0.5",
        "id.resp_h": "192.0.2.10",
        "id.resp_p": 443,
        "proto": "tcp",
        "orig_bytes": 100,
        "resp_bytes": 50,
    }
    alert = pipeline.infer_event(event, PositiveModel(), logging.getLogger("test"))
    assert alert is not None
    assert alert["source"] == "zeek"


def test_packet_capture_source_is_preserved_for_alerts(monkeypatch, tmp_path):
    import src.nids_pipeline as pipeline

    class PositiveModel:
        model_name = "FixtureModel"
        def predict(self, features):
            return 1, 0.95

    monkeypatch.setattr(pipeline, "LOG_DIR", tmp_path)
    monkeypatch.setattr(pipeline, "SINKS", None)
    event = {
        "source": "pcap",
        "id.orig_h": "10.0.0.5",
        "id.resp_h": "192.0.2.10",
        "id.resp_p": 443,
        "proto": "tcp",
        "orig_bytes": 100,
        "resp_bytes": 50,
    }
    alert = pipeline.infer_event(event, PositiveModel(), logging.getLogger("test"))
    assert alert is not None
    assert alert["source"] == "pcap"
