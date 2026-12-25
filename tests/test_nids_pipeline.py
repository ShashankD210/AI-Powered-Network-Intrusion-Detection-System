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


def test_invalid_numeric_values_are_safe():
    features = event_to_features({"flow": {"age": "not-a-number"}})
    assert features["duration"] == 0
