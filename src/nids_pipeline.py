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
FEATURE_NAMES = [
    "duration", "src_bytes", "dst_bytes", "land",
    "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "count", "srv_count", "serror_rate", "rerror_rate",
    "same_srv_rate", "diff_srv_rate",
]
PROTOCOLS = {"tcp": 1, "udp": 2, "icmp": 3, "icmpv6": 3}
STOP = False

SINKS: "OutputSinks | None" = None
EVENTS_PROCESSED = Counter("nids_events_processed_total", "Network events processed for inference", ["source"])
ML_ALERTS = Counter("nids_ml_alerts_total", "Model-positive network alerts emitted", ["severity"])
INFERENCE_ERRORS = Counter("nids_inference_errors_total", "Errors during feature extraction or inference")
INFERENCE_CONFIDENCE = Histogram("nids_inference_confidence", "Confidence of model-positive detections", buckets=(0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.99, 1.0))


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
    """Normalize Suricata EVE or Zeek conn events into stable model features."""
    record = event.get("flow", {}) if isinstance(event.get("flow"), dict) else {}
    src = event.get("src_ip") or event.get("id.orig_h") or event.get("orig_h") or "0.0.0.0"
    dst = event.get("dest_ip") or event.get("dst_ip") or event.get("id.resp_h") or event.get("resp_h") or "0.0.0.0"
    proto = str(event.get("proto") or event.get("protocol") or "").lower()
    duration = _number(record.get("age", event.get("duration", event.get("duration_sec", 0))))
    src_bytes = _number(record.get("bytes_toserver", event.get("orig_bytes", event.get("src_bytes", 0))))
    dst_bytes = _number(record.get("bytes_toclient", event.get("resp_bytes", event.get("dst_bytes", 0))))
    packets = _number(record.get("pkts_toserver", event.get("orig_pkts", 0))) + _number(record.get("pkts_toclient", event.get("resp_pkts", 0)))
    state = str(event.get("conn_state") or event.get("state") or "").upper()
    service = str(event.get("app_proto") or event.get("service") or "").lower()
    return {
        "duration": duration,
        "protocol_type": float(PROTOCOLS.get(proto, 0)),
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "land": float(src == dst),
        "wrong_fragment": _number(event.get("wrong_fragment", 0)),
        "urgent": _number(event.get("urgent", 0)),
        "hot": float(service in {"http", "https", "dns", "ssh"}),
        "num_failed_logins": _number(event.get("failed_logins", 0)),
        "logged_in": float(state in {"SF", "S1", "ESTABLISHED"}),
        "num_compromised": _number(event.get("num_compromised", 0)),
        "num_root": _number(event.get("num_root", 0)),
        "num_file_creations": _number(event.get("num_file_creations", 0)),
        "num_shells": _number(event.get("num_shells", 0)),
        "num_access_files": _number(event.get("num_access_files", 0)),
        "count": packets,
        "srv_count": packets,
        "serror_rate": float(state in {"S0", "REJ", "RSTO", "RSTR"}),
        "rerror_rate": float(state in {"REJ", "RSTO", "RSTR"}),
        "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0,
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
        self.model = joblib.load(model_path)
        self.scaler = joblib.load(scaler_path)
        self.features = list(getattr(self.model, "feature_names_in_", getattr(self.scaler, "feature_names_in_", FEATURE_NAMES)))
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


def infer_event(event: dict[str, Any], bundle: ModelBundle, logger: logging.Logger) -> dict[str, Any] | None:
    normalized = normalize_event(event)
    source = "suricata" if event.get("event_type") == "flow" else "pcap" if event.get("source") == "pcap" else "zeek"
    EVENTS_PROCESSED.labels(source).inc()
    append_jsonl(LOG_DIR / "features.jsonl", normalized)
    if SINKS:
        SINKS.publish("nids.features", normalized, "nids-features")
    label, confidence = bundle.predict(normalized["features"])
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
        "source": event.get("event_type") or event.get("service") or "network_event",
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
                yield json.loads(line)
                continue
            except json.JSONDecodeError:
                pass
            if fields:
                values = line.split("\t")
                if len(values) == len(fields):
                    yield {key: (None if value == "-" else value) for key, value in zip(fields, values)}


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
