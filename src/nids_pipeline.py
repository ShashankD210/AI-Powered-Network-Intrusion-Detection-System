"""Real event ingestion and model inference for AI-NIDS.

Consumes Suricata EVE JSON and Zeek conn.log JSON/TSV records. Optional Scapy
capture aggregates packets into bidirectional flows. Alerts are emitted only
when a trained model artifact is available; no random/demo alerts are created.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import socket
import sys
import threading
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import joblib
import numpy as np
from prometheus_client import Counter, Histogram, start_http_server

LOG_DIR = Path(os.getenv("NIDS_LOG_DIR", Path.home() / ".ai_nids/logs"))
MODEL_DIR = Path(os.getenv("NIDS_MODEL_DIR", Path.home() / ".ai_nids/models"))
MODEL_SCHEMA_VERSION = "flow-v1"
FEATURE_NAMES = [
    "duration", "protocol_type", "src_bytes", "dst_bytes", "src_packets",
    "dst_packets", "src_port", "dst_port", "count", "srv_count",
    "serror_rate", "rerror_rate", "same_srv_rate", "diff_srv_rate",
    "tcp_syn", "tcp_ack", "tcp_rst", "tcp_fin", "service_http", "service_dns",
]
PROTOCOLS = {"tcp": 1, "udp": 2, "icmp": 3, "icmpv6": 3}
STOP = False

SINKS: "OutputSinks | None" = None
EVENTS_PROCESSED = Counter("nids_events_processed_total", "Network events processed for inference", ["source"])
ML_ALERTS = Counter("nids_ml_alerts_total", "Model-positive network alerts emitted", ["severity"])
SIGNATURE_ALERTS = Counter("nids_signature_alerts_total", "Suricata signature alerts emitted", ["severity"])
INFERENCE_ERRORS = Counter("nids_inference_errors_total", "Errors during feature extraction or inference")
INFERENCE_CONFIDENCE = Histogram("nids_inference_confidence", "Confidence of model-positive detections", buckets=(0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.99, 1.0))
INFERENCE_LATENCY = Histogram("nids_inference_seconds", "Feature-to-model inference latency", ["source"], buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0))


class OutputSinks:
    """Best-effort Kafka and Elasticsearch sinks; JSONL remains the local source of truth."""
    def __init__(self) -> None:
        self.kafka = None
        self.elasticsearch = None
        broker = os.getenv("KAFKA_BROKER")
        if broker:
            try:
                from kafka import KafkaProducer
                self.kafka = KafkaProducer(
                    bootstrap_servers=broker.split(","),
                    value_serializer=lambda value: json.dumps(value, default=str).encode("utf-8"),
                    retries=3,
                )
            except Exception:
                self.kafka = None
        es_url = os.getenv("ELASTICSEARCH_URL")
        if es_url:
            try:
                from elasticsearch import Elasticsearch
                self.elasticsearch = Elasticsearch(es_url, request_timeout=2)
            except Exception:
                self.elasticsearch = None

    def publish(self, topic: str, payload: dict[str, Any], index: str) -> None:
        if self.kafka:
            try:
                self.kafka.send(topic, payload)
            except Exception:
                pass
        if self.elasticsearch:
            try:
                self.elasticsearch.index(index=index, document=payload)
            except Exception:
                pass


def configure_logging() -> logging.Logger:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("nids.pipeline")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
    return logger


def log_event(logger: logging.Logger, level: int, event: str, **fields: Any) -> None:
    logger.log(level, json.dumps({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "service": "nids-inference",
        "event": event,
        **fields,
    }, default=str))


def _number(value: Any, default: float = 0.0) -> float:
    try:
        result = float(value)
        return result if np.isfinite(result) else default
    except (TypeError, ValueError):
        return default


def event_to_features(event: dict[str, Any]) -> dict[str, float]:
    """Map Suricata EVE, Zeek conn.log, or packet-flow records to flow-v1."""
    record = event.get("flow", {}) if isinstance(event.get("flow"), dict) else {}
    src = event.get("src_ip") or event.get("id.orig_h") or event.get("orig_h") or "0.0.0.0"
    dst = event.get("dest_ip") or event.get("dst_ip") or event.get("id.resp_h") or event.get("resp_h") or "0.0.0.0"
    proto = str(event.get("proto") or event.get("protocol") or "").lower()
    src_port = _number(event.get("src_port", event.get("id.orig_p", event.get("orig_p", 0))))
    dst_port = _number(event.get("dest_port", event.get("id.resp_p", event.get("resp_p", 0))))
    duration = _number(record.get("age", event.get("duration", event.get("duration_sec", 0))))
    src_bytes = _number(record.get("bytes_toserver", event.get("orig_bytes", event.get("src_bytes", 0))))
    dst_bytes = _number(record.get("bytes_toclient", event.get("resp_bytes", event.get("dst_bytes", 0))))
    src_packets = _number(record.get("pkts_toserver", event.get("orig_pkts", event.get("src_packets", 0))))
    dst_packets = _number(record.get("pkts_toclient", event.get("resp_pkts", event.get("dst_packets", 0))))
    packets = src_packets + dst_packets
    state = str(event.get("conn_state") or event.get("state") or "").upper()
    service = str(event.get("app_proto") or event.get("service") or "").lower()
    failed = state in {"S0", "REJ", "RSTO", "RSTR", "SHR"}
    rejected = state in {"REJ", "RSTO", "RSTR"}
    tcp = event.get("tcp", {}) if isinstance(event.get("tcp"), dict) else {}
    raw_flags = tcp.get("tcp_flags", event.get("tcp_flags", event.get("history", "")))
    flags_text = str(raw_flags).lower()
    hex_candidate = flags_text[2:] if flags_text.startswith("0x") else flags_text
    is_hex_flags = bool(hex_candidate) and all(char in "0123456789abcdef" for char in hex_candidate)
    history_text = "" if is_hex_flags else flags_text
    try:
        flags_number = int(str(raw_flags), 16) if isinstance(raw_flags, str) else int(raw_flags)
    except (TypeError, ValueError):
        flags_number = 0
    def has_flag(name: str, mask: int, letter: str) -> float:
        return float(bool(flags_number & mask) or letter in history_text)
    http = service in {"http", "https", "http2"} or int(dst_port) in {80, 443, 8000, 8080}
    dns = service == "dns" or int(dst_port) == 53
    return {
        "duration": duration,
        "protocol_type": float(PROTOCOLS.get(proto, 0)),
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "src_packets": src_packets,
        "dst_packets": dst_packets,
        "src_port": src_port,
        "dst_port": dst_port,
        "count": _number(event.get("count", packets)),
        "srv_count": _number(event.get("srv_count", packets)),
        "serror_rate": _number(event.get("serror_rate", float(failed))),
        "rerror_rate": _number(event.get("rerror_rate", float(rejected))),
        "same_srv_rate": _number(event.get("same_srv_rate", 1.0)),
        "diff_srv_rate": _number(event.get("diff_srv_rate", 0.0)),
        "tcp_syn": has_flag("syn", 0x02, "s"),
        "tcp_ack": has_flag("ack", 0x10, "a"),
        "tcp_rst": has_flag("rst", 0x04, "r"),
        "tcp_fin": has_flag("fin", 0x01, "f"),
        "service_http": float(http),
        "service_dns": float(dns),
    }


class ModelBundle:
    def __init__(self, model_dir: Path = MODEL_DIR):
        model_path = model_dir / "rf_model.pkl"
        scaler_path = model_dir / "scaler.pkl"
        if not model_path.is_file() or not scaler_path.is_file():
            raise FileNotFoundError(
                f"Trained model artifacts missing: expected {model_path} and {scaler_path}. "
                "Train with representative labeled traffic before enabling inference."
            )
        metadata_path = model_dir / "model_metadata.json"
        if not metadata_path.is_file():
            raise ValueError("Model metadata is missing; retrain using scripts/train_nids_model.py with labeled flow data")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        if metadata.get("schema_version") != MODEL_SCHEMA_VERSION:
            raise ValueError("Model feature schema is incompatible; retrain using the current flow-v1 schema")
        if metadata.get("training_data_type") != "user_supplied_labeled_flows":
            raise ValueError("Model was not trained from user-supplied labeled flow data")
        self.model = joblib.load(model_path)
        self.scaler = joblib.load(scaler_path)
        self.features = list(metadata.get("feature_names", []))
        if self.features != FEATURE_NAMES:
            raise ValueError("Model metadata feature names do not match the current flow-v1 schema")
        scaler_features = list(getattr(self.scaler, "feature_names_in_", self.features))
        if scaler_features != self.features:
            raise ValueError("Scaler feature order differs from model metadata")
        self.model_name = type(self.model).__name__

    def predict(self, values: dict[str, float]) -> tuple[int, float]:
        vector = np.asarray([[values.get(name, 0.0) for name in self.features]], dtype=float)
        scaled = self.scaler.transform(vector)
        label = int(self.model.predict(scaled)[0])
        probabilities = getattr(self.model, "predict_proba", None)
        confidence = float(max(probabilities(scaled)[0])) if probabilities else float(label)
        return label, confidence


def normalize_event(event: dict[str, Any]) -> dict[str, Any]:
    features = event_to_features(event)
    return {
        "timestamp": event.get("timestamp") or event.get("ts") or datetime.now(timezone.utc).isoformat(),
        "src_ip": event.get("src_ip") or event.get("id.orig_h") or event.get("orig_h") or "unknown",
        "dst_ip": event.get("dest_ip") or event.get("dst_ip") or event.get("id.resp_h") or event.get("resp_h") or "unknown",
        "dst_port": int(_number(event.get("dest_port", event.get("id.resp_p", event.get("resp_p", 0))))),
        "protocol": str(event.get("proto") or event.get("protocol") or "unknown").upper(),
        "features": features,
    }


def append_jsonl(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, separators=(",", ":")) + "\n")


def event_source(event: dict[str, Any]) -> str:
    """Return the originating sensor for an event without guessing unknown sources."""
    if event.get("event_type") == "flow":
        return "suricata"
    declared_source = event.get("source")
    if declared_source in {"zeek", "pcap"}:
        return str(declared_source)
    if any(key in event for key in ("id.orig_h", "orig_h")):
        return "zeek"
    return "network_event"


def infer_event(event: dict[str, Any], bundle: ModelBundle, logger: logging.Logger) -> dict[str, Any] | None:
    if event.get("event_type") == "alert":
        EVENTS_PROCESSED.labels("suricata").inc()
        signature = event.get("alert", {}) if isinstance(event.get("alert"), dict) else {}
        raw_severity = int(_number(signature.get("severity", 3), 3))
        severity = {1: "critical", 2: "high", 3: "medium"}.get(raw_severity, "low")
        alert = {
            "timestamp": event.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "alert_id": f"NIDS-SURICATA-{uuid.uuid4().hex[:12]}",
            "type": signature.get("category") or signature.get("signature") or "Suricata signature",
            "severity": severity,
            "src_ip": event.get("src_ip", "unknown"),
            "dst_ip": event.get("dest_ip", "unknown"),
            "dst_port": int(_number(event.get("dest_port", 0))),
            "protocol": str(event.get("proto", "unknown")).upper(),
            "confidence": 1.0,
            "model": "Suricata signature engine",
            "action": "logged",
            "source": "suricata_signature",
        }
        append_jsonl(LOG_DIR / "ml_alerts.jsonl", alert)
        SIGNATURE_ALERTS.labels(severity).inc()
        log_event(logger, logging.WARNING, "signature_alert", alert_id=alert["alert_id"], signature=alert["type"], severity=severity)
        if SINKS:
            SINKS.publish("nids.alerts", alert, "nids-alerts")
        return alert

    normalized = normalize_event(event)
    source = event_source(event)
    EVENTS_PROCESSED.labels(source).inc()
    append_jsonl(LOG_DIR / "features.jsonl", normalized)
    if SINKS:
        SINKS.publish("nids.features", normalized, "nids-features")
    inference_started = time.perf_counter()
    try:
        label, confidence = bundle.predict(normalized["features"])
    finally:
        INFERENCE_LATENCY.labels(source).observe(time.perf_counter() - inference_started)
    if label != 1:
        return None
    alert = {
        "timestamp": normalized["timestamp"],
        "alert_id": f"NIDS-{uuid.uuid4().hex[:12]}",
        "type": "ML anomaly",
        "severity": "high" if confidence >= 0.9 else "medium",
        "src_ip": normalized["src_ip"],
        "dst_ip": normalized["dst_ip"],
        "dst_port": normalized["dst_port"],
        "protocol": normalized["protocol"],
        "confidence": round(confidence, 5),
        "model": bundle.model_name,
        "action": "logged",
        "source": source,
    }
    append_jsonl(LOG_DIR / "ml_alerts.jsonl", alert)
    ML_ALERTS.labels(alert["severity"]).inc()
    INFERENCE_CONFIDENCE.observe(confidence)
    log_event(logger, logging.WARNING, "model_alert", alert_id=alert["alert_id"], src_ip=alert["src_ip"], dst_ip=alert["dst_ip"], confidence=alert["confidence"])
    if SINKS:
        SINKS.publish("nids.alerts", alert, "nids-alerts")
    return alert


def iter_suricata(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                event = json.loads(line)
                if event.get("event_type") in {"flow", "alert"}:
                    yield event
            except json.JSONDecodeError:
                continue


def iter_zeek_json(path: Path) -> Iterable[dict[str, Any]]:
    """Read Zeek JSON logs and tab-separated logs with #fields headers."""
    fields: list[str] = []
    with path.open(encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.rstrip("\n")
            if not line:
                continue
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#") or line.startswith("@"):
                continue
            try:
                event = json.loads(line)
                event.setdefault("source", "zeek")
                yield event
                continue
            except json.JSONDecodeError:
                pass
            if fields:
                values = line.split("\t")
                if len(values) == len(fields):
                    event = {key: (None if value == "-" else value) for key, value in zip(fields, values)}
                    event["source"] = "zeek"
                    yield event


def follow_file(path: Path, parser: Any, bundle: ModelBundle, logger: logging.Logger) -> None:
    # Process existing records once, then tail newly appended records.
    try:
        for event in parser(path):
            if STOP:
                return
            try:
                infer_event(event, bundle, logger)
            except Exception as exc:
                INFERENCE_ERRORS.inc()
                log_event(logger, logging.ERROR, "inference_error", error=str(exc))
    except FileNotFoundError:
        while not STOP and not path.exists():
            time.sleep(1)
        if STOP:
            return
        for event in parser(path):
            if STOP:
                return
            try:
                infer_event(event, bundle, logger)
            except Exception as exc:
                log_event(logger, logging.ERROR, "inference_error", error=str(exc))

    zeek_fields: list[str] = []
    if parser is iter_zeek_json and path.exists():
        with path.open("r", encoding="utf-8", errors="replace") as source:
            for header in source:
                if header.startswith("#fields"):
                    zeek_fields = header.rstrip("\n").split("\t")[1:]
    while not STOP:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                handle.seek(0, os.SEEK_END)
                position = handle.tell()
            break
        except FileNotFoundError:
            time.sleep(1)
    while not STOP:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                handle.seek(position)
                line = handle.readline()
                if not line:
                    time.sleep(0.25)
                    continue
                position = handle.tell()
            if parser is iter_zeek_json and line.startswith("#fields"):
                zeek_fields = line.rstrip("\n").split("\t")[1:]
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                values = line.rstrip("\n").split("\t")
                if not zeek_fields or len(values) != len(zeek_fields):
                    continue
                event = {key: (None if value == "-" else value) for key, value in zip(zeek_fields, values)}
                event["source"] = "zeek"
            if parser is iter_suricata and event.get("event_type") not in {"flow", "alert"}:
                continue
            try:
                infer_event(event, bundle, logger)
            except Exception as exc:
                log_event(logger, logging.ERROR, "inference_error", error=str(exc))
        except FileNotFoundError:
            time.sleep(1)


def run_pcap(interface: str, bundle: ModelBundle, logger: logging.Logger) -> None:
    try:
        from scapy.all import IP, IPv6, TCP, UDP, ICMP, sniff
    except ImportError as exc:
        raise RuntimeError("Scapy is required for --interface capture") from exc
    flows: dict[tuple, dict[str, Any]] = defaultdict(lambda: {"start": time.time(), "orig_bytes": 0, "resp_bytes": 0, "orig_pkts": 0, "resp_pkts": 0})
    def handle(packet: Any) -> None:
        if IP not in packet and IPv6 not in packet:
            return
        ip = packet[IP] if IP in packet else packet[IPv6]
        proto = "tcp" if TCP in packet else "udp" if UDP in packet else "icmp" if ICMP in packet else str(ip.nh if hasattr(ip, "nh") else ip.proto)
        sport = int(packet.sport) if hasattr(packet, "sport") else 0
        dport = int(packet.dport) if hasattr(packet, "dport") else 0
        src, dst = str(ip.src), str(ip.dst)
        forward = (src, sport, dst, dport, proto)
        reverse = (dst, dport, src, sport, proto)
        key, direction = (forward, "orig") if forward <= reverse else (reverse, "resp")
        flow = flows[key]
        flow[f"{direction}_bytes"] += len(packet)
        flow[f"{direction}_pkts"] += 1
        flow.update({"id.orig_h": key[0], "id.resp_h": key[2], "id.resp_p": key[3], "proto": proto, "duration": max(0, time.time() - flow["start"]), "conn_state": "SF", "source": "pcap"})
        packet_count = flow["orig_pkts"] + flow["resp_pkts"]
        if packet_count >= 10 and packet_count % 10 == 0:
            try:
                infer_event(flow, bundle, logger)
            except Exception as exc:
                INFERENCE_ERRORS.inc()
                log_event(logger, logging.ERROR, "packet_inference_error", error=str(exc))
    log_event(logger, logging.INFO, "packet_capture_started", interface=interface)
    sniff(iface=interface, prn=handle, store=False, stop_filter=lambda _: STOP)


def main() -> int:
    parser = argparse.ArgumentParser(description="Suricata/Zeek event to ML inference pipeline")
    parser.add_argument("--suricata-eve", type=Path, default=Path("/var/log/suricata/eve.json"))
    parser.add_argument("--zeek-conn", type=Path)
    parser.add_argument("--interface", help="Optional live packet capture interface (requires CAP_NET_RAW)")
    parser.add_argument("--model-dir", type=Path, default=MODEL_DIR)
    args = parser.parse_args()
    logger = configure_logging()
    metrics_port = int(os.getenv("NIDS_METRICS_PORT", "0"))
    if metrics_port > 0:
        metrics_host = os.getenv("NIDS_METRICS_HOST", "127.0.0.1")
        start_http_server(metrics_port, addr=metrics_host)
        log_event(logger, logging.INFO, "metrics_server_started", host=metrics_host, port=metrics_port)
    global SINKS
    SINKS = OutputSinks()
    try:
        bundle = ModelBundle(args.model_dir)
    except Exception as exc:
        log_event(logger, logging.ERROR, "model_unavailable", error=str(exc))
        return 2
    def stop_handler(*_: Any) -> None:
        global STOP
        STOP = True
    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)
    if args.interface:
        run_pcap(args.interface, bundle, logger)
    else:
        paths = [p for p in (args.suricata_eve, args.zeek_conn) if p]
        if not paths:
            paths = [args.suricata_eve]
        readers = [
            threading.Thread(
                target=follow_file,
                args=(path, iter_zeek_json if path == args.zeek_conn else iter_suricata, bundle, logger),
                daemon=True,
                name=f"reader-{path.name}",
            )
            for path in paths
        ]
        for reader in readers:
            reader.start()
        while not STOP and any(reader.is_alive() for reader in readers):
            time.sleep(0.5)
        for reader in readers:
            reader.join(timeout=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
