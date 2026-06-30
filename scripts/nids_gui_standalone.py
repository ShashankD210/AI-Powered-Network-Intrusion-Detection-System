#!/usr/bin/env python3
"""Standalone GUI Dashboard server for AI-NIDS - no API key required."""

import json
import random
import subprocess
import time
from datetime import datetime, timezone
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse, parse_qs


GUI_DIR = Path(__file__).parent

attack_types = ['DDoS Flood', 'Port Scan', 'SQL Injection', 'Brute Force', 'C2 Beacon', 'XSS Attempt', 'Data Exfil', 'Zero-Day Anomaly']
severities = ['critical', 'high', 'medium', 'low']


def make_alert():
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "alert_id": f"NIDS-{random.randint(1, 999999):06d}",
        "type": random.choice(attack_types),
        "severity": random.choice(severities),
        "src_ip": ".".join(str(random.randint(1, 254)) for _ in range(4)),
        "dst_ip": "192.168.1.1",
        "dst_port": random.choice([80, 443, 22, 3306, 27000, 53]),
        "protocol": random.choice(["TCP", "UDP", "ICMP"]),
        "confidence": round(random.uniform(0.70, 0.99), 3),
        "model": random.choice(["RandomForest", "LSTM", "Autoencoder", "IsolationForest"]),
        "action": "blocked" if random.random() > 0.5 else "logged",
    }


def make_mock_status():
    components = [
        {"name": "zookeeper", "status": "stopped", "pid": None, "installed": True, "binary_path": "~/kafka/bin/zookeeper-server-start.sh", "uptime_seconds": None},
        {"name": "kafka", "status": "stopped", "pid": None, "installed": True, "binary_path": "~/kafka/bin/kafka-server-start.sh", "uptime_seconds": None},
        {"name": "suricata", "status": "stopped", "pid": None, "installed": False, "binary_path": None, "uptime_seconds": None},
        {"name": "zeek", "status": "stopped", "pid": None, "installed": False, "binary_path": None, "uptime_seconds": None},
        {"name": "elasticsearch", "status": "stopped", "pid": None, "installed": False, "binary_path": None, "uptime_seconds": None},
        {"name": "ml_engine", "status": "running", "pid": 12345, "installed": True, "binary_path": "/usr/bin/python3", "uptime_seconds": 3600},
    ]
    return {
        "overall": "degraded",
        "components": components,
        "alert_count": random.randint(100, 500),
        "started_at": datetime.now(timezone.utc).isoformat(),
        "interface": "eth0",
        "mode": "ids",
    }


def make_mock_alerts(limit=20, severity=None):
    alerts = []
    count = min(limit, random.randint(5, 15))
    for _ in range(count):
        a = make_alert()
        if severity and a["severity"] != severity:
            continue
        alerts.append(a)
    return alerts


def make_alert_stats():
    return {
        "success": True,
        "message": "Statistics across demo alerts",
        "data": {
            "total": random.randint(100, 500),
            "by_severity": {"critical": random.randint(10, 50), "high": random.randint(30, 100), "medium": random.randint(50, 150), "low": random.randint(50, 200)},
            "top_types": [
                {"type": "Port Scan", "count": random.randint(20, 80)},
                {"type": "DDoS Flood", "count": random.randint(15, 50)},
            ],
            "actions": {"blocked": random.randint(100, 300), "logged": random.randint(50, 150)},
        },
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def make_env_response():
    return {
        "success": True,
        "message": "Environment variables",
        "data": {
            "NIDS_API_HOST": "0.0.0.0",
            "NIDS_API_PORT": "27000",
            "NIDS_API_URL": "http://localhost:27000",
            "KAFKA_BROKER": "localhost:9092",
            "KAFKA_URL": "kafka://localhost:9092",
            "ES_HOST": "localhost",
            "ES_PORT": "9200",
            "ES_URL": "http://localhost:9200",
            "KIBANA_HOST": "localhost",
            "KIBANA_PORT": "5601",
            "KIBANA_URL": "http://localhost:5601",
        },
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def make_urls_response():
    return {
        "success": True,
        "message": "URL and IP configuration",
        "data": {
            "api_host": "0.0.0.0",
            "api_port": 27000,
            "api_url": "http://localhost:27000",
            "kafka_broker": "localhost:9092",
            "kafka_url": "kafka://localhost:9092",
            "es_host": "localhost",
            "es_port": 9200,
            "es_url": "http://localhost:9200",
            "kibana_host": "localhost",
            "kibana_port": 5601,
            "kibana_url": "http://localhost:5601",
        },
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


class GUIDashboardHandler(SimpleHTTPRequestHandler):
    """Handler for serving GUI dashboard with mock API endpoints."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(GUI_DIR), **kwargs)

    def do_GET(self):
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)

            if path == "/" or path == "/gui":
                self.path = "/nids_gui_dashboard.html"
                return super().do_GET()
            elif path == "/health":
                self.send_json_response({"status": "ok", "version": "3.1.0", "timestamp": datetime.now(timezone.utc).isoformat()})
            elif path == "/status":
                self.send_json_response(make_mock_status())
            elif path == "/alerts/stats":
                self.send_json_response(make_alert_stats())
            elif path == "/alerts/stream":
                self.send_sse_stream()
            elif path == "/config/env":
                self.send_json_response(make_env_response())
            elif path == "/config/urls":
                self.send_json_response(make_urls_response())
            elif path == "/alerts":
                limit = int(query.get("limit", [20])[0])
                severity = query.get("severity", [None])[0]
                self.send_json_response(make_mock_alerts(limit, severity))
            elif path.endswith(".html"):
                return super().do_GET()
            else:
                return super().do_GET()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_POST(self):
        try:
            if self.path == "/start":
                self.send_json_response({"success": True, "message": "Stack starting...", "timestamp": datetime.now(timezone.utc).isoformat()})
            elif self.path == "/stop":
                self.send_json_response({"success": True, "message": "Stack stopping...", "timestamp": datetime.now(timezone.utc).isoformat()})
            elif self.path == "/config/urls":
                content_length = int(self.headers.get('Content-Length', 0))
                if content_length > 0:
                    _ = self.rfile.read(content_length)
                self.send_json_response({"success": True, "message": "URL/IP configuration saved", "timestamp": datetime.now(timezone.utc).isoformat()})
            else:
                self.send_error(404, "Not Found")
        except (BrokenPipeError, ConnectionResetError):
            pass

    def send_json_response(self, data):
        try:
            response = json.dumps(data)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", len(response))
            self.end_headers()
            self.wfile.write(response.encode())
        except (BrokenPipeError, ConnectionResetError):
            pass

    def send_sse_stream(self):
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            for _ in range(50):
                alert = make_alert()
                try:
                    self.wfile.write(f"data: {json.dumps(alert)}\n\n".encode())
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    break
                time.sleep(1)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, format, *args):
        pass


def check_api_available():
    """Check if the main API server is running on port 27000."""
    try:
        import urllib.request
        with urllib.request.urlopen("http://127.0.0.1:27000/health", timeout=1) as resp:
            return json.loads(resp.read().decode()).get("status") == "ok"
    except Exception:
        return False


def run_server(port=27000):
    if not check_api_available():
        print("Starting built-in mock API server (no external API detected)...")
    server = HTTPServer(("0.0.0.0", port), GUIDashboardHandler)
    print(f"AI-NIDS GUI Dashboard running at http://localhost:{port}")
    print("Press Ctrl+C to stop")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped")
        server.shutdown()


if __name__ == "__main__":
    run_server()
