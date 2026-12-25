# AI-NIDS

AI-Powered Network Intrusion Detection System — API v3.1

A modular NIDS stack combining signature-based detection (Suricata, Zeek) with machine learning (Random Forest, Isolation Forest, LSTM, Autoencoder) served through a FastAPI REST interface. Includes Kafka for streaming, Elasticsearch for storage, and a standalone Linux executable.

## Features

- REST API for full NIDS stack control (start / stop / status)
- Signature detection via Suricata and Zeek
- ML-based anomaly detection with scikit-learn / PyTorch / TensorFlow
- Kafka streaming pipeline for real-time feature processing
- Elasticsearch + Kibana for alert indexing and dashboards
- Server-Sent Events (SSE) live alert stream
- Standalone Linux executable (no Python / venv required)
- Cross-platform launchers (Linux bash, Windows PowerShell, Batch, Python)
- Interactive CLI terminal dashboard (Rich-based)
- Web GUI monitoring dashboard (dark theme, btop-like)

## Prerequisites

- **Linux** (primary), **macOS** (limited), **Windows** (WSL recommended)
- Python 3.10+ (system or via pyenv)
- `python3 -m venv` support
- 4+ GB RAM recommended (ML dependencies are large)
- Root / sudo for network capture and service installation

## Project Structure

```
.
├── bin/
│   └── nids_api_linux_standalone   # Standalone Linux executable
├── config/
│   ├── requirements.txt            # Python dependencies
│   ├── models/                     # Trained ML models
│   └── rules/                      # Suricata / Zeek rules
├── scripts/
│   ├── ai_nids.sh                  # Main NIDS orchestration
│   ├── nids_cli_dashboard.py       # Interactive CLI monitoring dashboard
│   ├── nids_gui_dashboard.html     # Web GUI monitoring dashboard
│   ├── nids_gui_standalone.py      # Standalone GUI server (no API key)
│   ├── run_gui_standalone.sh       # Launcher for standalone GUI
│   ├── nids_api_launcher.py        # Cross-platform Python launcher
│   ├── nids_api_launcher_linux.sh  # Linux bash launcher
│   ├── nids_api_launcher.bat       # Windows Batch launcher
│   └── nids_api_launcher.ps1       # Windows PowerShell launcher
├── src/
│   ├── nids_api.py                 # FastAPI application
├── Makefile                        # Build / run / dashboard targets
└── .venv/                          # Python virtual environment
```

## Installation

### Using Make (recommended)

Set an API admin token before starting the protected API:

```bash
export NIDS_API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
make install
```

This creates `.venv` (if missing) and installs all dependencies from `config/requirements.txt`.

### Manual

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r config/requirements.txt
```

## Running the API

### Option 1: Make

```bash
export NIDS_API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
make run
```

API runs on `http://127.0.0.1:27000` (loopback only by default). Protected requests must include `Authorization: Bearer $NIDS_API_TOKEN`. Set HOST=0.0.0.0 only behind a properly secured reverse proxy/firewall.

### Option 2: Direct uvicorn

```bash
.venv/bin/uvicorn src.nids_api:app --host 127.0.0.1 --port 27000
```

### Option 3: Standalone executable (no venv / Python needed)

```bash
./bin/nids_api_linux_standalone
```

### Option 4: Launcher scripts

```bash
./scripts/nids_api_launcher_linux.sh
# or
python3 scripts/nids_api_launcher.py
```

### Option 5: Windows

```powershell
.\scripts\nids_api_launcher.ps1
# or
.\scripts\nids_api_launcher.bat
```

### Option 6: CLI Terminal Dashboard

```bash
make dashboard
# or
.venv/bin/python scripts/nids_cli_dashboard.py
```

Interactive Rich-based dashboard for monitoring status, browsing alerts, editing configuration, and running quick actions.

## Make Commands

| Command | Description |
|---------|-------------|
| `make install` | Create venv (if needed) and install dependencies |
| `make run` | Start API with auto-reload |
| `make compile` | Build standalone executable with PyInstaller |
| `make service-install` | Install systemd user service |
| `make service-start` | Start systemd user service |
| `make service-stop` | Stop systemd user service |
| `make service-reload` | Reload systemd user daemon |
| `make clean` | Remove `.venv`, `dist`, `build`, `__pycache__` |
| `make dashboard` | Launch interactive CLI terminal dashboard |
| `make gui` | Start API + open web GUI dashboard in browser |
| `make gui-standalone` | Start standalone GUI dashboard (no API key needed) |
| `make cli` | Launch simple CLI interface |

## NIDS Orchestration Commands

The `scripts/ai_nids.sh` script controls the full NIDS stack:

```bash
./scripts/ai_nids.sh install      # Install system deps + Python deps + setup
./scripts/ai_nids.sh setup        # Create dirs, configs, and venv
./scripts/ai_nids.sh train        # Train ML models
./scripts/ai_nids.sh start        # Start full stack
./scripts/ai_nids.sh stop         # Stop all services
./scripts/ai_nids.sh status       # Show component status
./scripts/ai_nids.sh test         # Run detection tests
./scripts/ai_nids.sh dashboard    # Open Kibana dashboard
./scripts/ai_nids.sh update       # Update Suricata rules
./scripts/ai_nids.sh report       # Generate detection report
./scripts/ai_nids.sh uninstall    # Remove NIDS data
```

Common options:
- `-i, --interface` — Network interface (default: `eth0`)
- `-m, --mode` — `ids` (passive) or `ips` (inline blocking)
- `-v, --verbose` — Verbose output

## Detection pipeline maturity

The orchestration path now uses real Suricata EVE and Zeek connection records (or optional authorized Scapy capture) for feature extraction and model inference; it no longer generates randomized ML alerts. This establishes a real ingestion path, **not** validated detection quality. Train only on representative, correctly labeled flow data, evaluate on a separate held-out dataset, review false positives and false negatives, and tune thresholds before operational use. Fixture tests validate software behavior but do not establish production detection accuracy.

## Security notes

- The API controls local services and must not be exposed directly to an untrusted network.
- The default bind address is 127.0.0.1; keep it loopback-only unless you place it behind an authenticated reverse proxy and firewall.
- Browser CORS is restricted to local origins by default. Set NIDS_CORS_ORIGINS to a comma-separated allowlist when required.
- /config/env masks values for environment keys containing PASSWORD, PASSWD, SECRET, TOKEN, API_KEY, PRIVATE_KEY, or CREDENTIAL; /config no longer returns the raw .env file.
- Use a dedicated, least-privilege service account. Do not run the API as root unless packet capture or service control explicitly requires it.

## API Endpoints

Once the server is running, endpoints are available under `http://localhost:27000`.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | API overview |
| `GET` | `/health` | Liveness probe |
| `GET` | `/status` | Full stack status + alert count |
| `GET` | `/status/{component}` | Single component status |
| `POST` | `/start` | Start full NIDS stack |
| `POST` | `/stop` | Stop full NIDS stack |
| `POST` | `/start/zookeeper` | Start Zookeeper |
| `POST` | `/start/kafka` | Start Kafka broker |
| `POST` | `/start/suricata` | Start Suricata IDS/IPS |
| `POST` | `/start/zeek` | Start Zeek analyzer |
| `POST` | `/start/elasticsearch` | Start Elasticsearch |
| `POST` | `/start/ml-engine` | Start ML inference engine |
| `POST` | `/stop/{component}` | Stop single component |
| `GET` | `/alerts` | Recent alerts (filterable) |
| `GET` | `/alerts/stats` | Alert statistics |
| `POST` | `/alerts/{alert_id}/feedback` | Record analyst verdict / false-positive review |
| `GET` | `/evaluation` | Latest evaluation and feedback summary |
| `GET` | `/metrics` | Prometheus metrics (unauthenticated scrape endpoint) |
| `GET` | `/alerts/stream` | Live alert stream (SSE) |
| `GET` | `/config` | All config files as JSON |
| `GET` | `/config/env` | `.env` variables |
| `GET` | `/config/validate` | Validate config + dependencies |

Interactive docs:
- Swagger UI: http://localhost:27000/docs
- ReDoc: http://localhost:27000/redoc

## CLI Terminal Dashboard

Launch an interactive terminal UI to monitor and control the stack without touching the web UI or raw CLI commands.

```bash
make dashboard
# or
.venv/bin/python scripts/nids_cli_dashboard.py
```

### Menu Options

| Key | Option | Description |
|-----|--------|-------------|
| `1` | Status | View component status, PIDs, and overall health |
| `2` | Alerts | Browse recent alerts with severity and model info |
| `3` | Configuration | View and edit interface, mode, Kafka / ES settings |
| `4` | Quick Actions | Run start / stop / train / update commands |
| `5` | Live Monitor | Auto-refreshing status view (1s refresh) |
| `6` | Setup Wizard | Step-by-step installation guide |
| `7` | Exit | Close dashboard |

Configuration changes made in the dashboard are saved to `~/.ai_nids/.env`.

## Web GUI Dashboard

Launch a modern, dark-themed web interface (btop-like) for real-time monitoring and configuration.

### Full GUI (with API backend)

```bash
make gui
# then open http://localhost:27000/gui
```

Or run the API and open the GUI manually:

```bash
make run
# Open in browser: http://localhost:27000/gui
```

### Standalone GUI (no API key required)

Run the GUI dashboard standalone without needing the full API backend:

```bash
make gui-standalone
# or
./scripts/run_gui_standalone.sh
# Open in browser: http://localhost:27000
```

This standalone mode provides mock/demo data for testing the interface without installing dependencies or configuring the NIDS stack.

### GUI Features

| Section | Description |
|---------|-------------|
| **Overview** | System health, alert count, interface, mode, active components |
| **Components** | Process status, PIDs, binary paths for every NIDS component |
| **Alerts** | Browse recent alerts with severity filtering and confidence scores |
| **Live Stream** | Real-time Server-Sent Events alert feed |
| **URL / IP Settings** | Configure API, Kafka, Elasticsearch, and Kibana URLs and IPs |
| **Environment** | View raw `.env` variables |

### URL & IP Configuration

The GUI provides a dedicated settings panel to configure all service endpoints. The same can be done via the API:

```bash
# Get current URL/IP config
curl http://localhost:27000/config/urls

# Update URL/IP config
curl -X POST http://localhost:27000/config/urls \
  -H "Content-Type: application/json" \
  -d '{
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
    "kibana_url": "http://localhost:5601"
  }'
```

Settings are persisted to `~/.ai_nids/.env` and take effect on next service restart.

## Usage Guide

### Quick start (API only)

```bash
make install
make run
```

Open `http://localhost:27000/docs` in a browser and use the Swagger UI.

### Quick start (GUI only)

```bash
make gui-standalone
# Open http://localhost:27000 in browser
```

### Quick start (full NIDS stack)

```bash
./scripts/ai_nids.sh install
./scripts/ai_nids.sh train
./scripts/ai_nids.sh start --interface eth0 --mode ids
./scripts/ai_nids.sh status
```

### Train ML models

```bash
make install
./scripts/ai_nids.sh train
```

Models are saved to `~/.ai_nids/models/`.

### Check alerts

```bash
# Via API
curl http://localhost:27000/alerts
curl http://localhost:27000/alerts/stats

# Via log file
tail -f ~/.ai_nids/logs/ml_alerts.jsonl
```

### Stop the stack

```bash
./scripts/ai_nids.sh stop
# or via API
curl -X POST http://localhost:27000/stop
```

### Run as systemd service

```bash
make service-install
make service-start
make service-stop
```

## Configuration

Runtime configuration lives in `~/.ai_nids/`:

| Path | Purpose |
|------|---------|
| `~/.ai_nids/.env` | Interface, mode, Kafka / ES / Kibana hosts |
| `~/.ai_nids/config/suricata.yaml` | Suricata rules and settings |
| `~/.ai_nids/config/zeek_node.cfg` | Zeek node configuration |
| `~/.ai_nids/config/ml_config.yaml` | ML model hyperparameters |
| `~/.ai_nids/models/` | Trained model files |
| `~/.ai_nids/logs/` | Alert logs and process logs |

## Troubleshooting

**Port 27000 already in use**
```bash
make run    # uses auto-reload on port 27000
# or change port:
.venv/bin/uvicorn src.nids_api:app --host 0.0.0.0 --port 27000
```

**Pip install fails**
- Ensure Python 3.8+ is installed: `python3 --version`
- Remove stale venv and recreate: `make clean && make install`

**Suricata / Zeek not found**
```bash
sudo ./scripts/ai_nids.sh install
```

**Permission denied on capture**
```bash
sudo ./scripts/ai_nids.sh start --interface eth0 --mode ids
```

**No alerts appearing**
- Ensure ML engine is started: `POST /start/ml-engine`
- Check log: `~/.ai_nids/logs/ml_engine.log`

## License

MIT

## Real event ingestion and ML inference

The legacy randomized alert generator has been removed from `ai_nids.sh start`. The inference worker now consumes Suricata EVE flow/alert records and Zeek `conn.log` JSON/TSV records, maps them into a versioned 20-feature `flow-v1` schema, applies the saved scaler and Random Forest, and writes detections to `NIDS_LOG_DIR/ml_alerts.jsonl`. Suricata signature alerts are preserved as signature detections and are not passed through the ML classifier. Optional direct Scapy packet capture remains available through `src/nids_pipeline.py --interface` and requires packet-capture privileges.

**Train from labeled sensor-derived flows before starting inference.** The CSV must contain the 20 `flow-v1` feature columns (see `src/nids_pipeline.py:FEATURE_NAMES`) and `true_label` (0=benign, 1=malicious), with at least five examples per class:

```bash
python scripts/train_nids_model.py --dataset /path/to/labeled-flows.csv --model-dir ./models
python src/nids_evaluation.py --dataset /path/to/held-out-labeled-flows.csv --model-dir ./models
```

Training writes `rf_model.pkl`, `scaler.pkl`, and `model_metadata.json`. The inference worker rejects legacy models without matching `flow-v1` metadata; retrain using real labeled flows rather than using the old synthetic NSL-KDD-style demo trainer. Evaluation records accuracy, precision, recall, F1, confusion counts, false-positive rate (FPR), false-negative rate (FNR), benign/malicious class support, and ROC AUC when both classes are present. FPR or FNR is `null` when its denominator class is absent; do not interpret an undefined rate as zero. Metrics are meaningful only for a representative, independently held-out labeled dataset. Analyst feedback is accepted only for an alert ID already present in the alert log; `GET /evaluation` reports both offline metrics and reviewed-alert false-positive/precision rates.
## API authentication and roles

Protected API routes require a bearer token. Configure a JSON token-to-role map in `NIDS_API_TOKENS` (or a single admin token with `NIDS_API_TOKEN`). Roles are:

| Role | Permissions |
|---|---|
| viewer | Read API data and status |
| analyst | Viewer plus alert feedback |
| operator | Viewer plus start/stop operations |
| admin | All operations, including configuration writes |

The API fails closed with HTTP 503 if no token is configured. `NIDS_API_AUTH_DISABLED=true` is only for isolated local development. Keep the API on loopback or behind a trusted TLS reverse proxy.

## Docker Compose stack

Copy `.env.compose.example` to `.env`, replace every example token with a unique high-entropy value, then run:

```bash
# Train first and place versioned model artifacts in ./models.
mkdir -p models sensor-logs/suricata sensor-logs/zeek
python scripts/train_nids_model.py --dataset /path/to/labeled-flows.csv --model-dir ./models
docker compose up -d --build
docker compose --profile sensors up -d
docker compose --profile observability up -d
```

The Compose file provisions Kafka (single-node KRaft), Elasticsearch, the API, optional Suricata/Zeek sensors **and the inference worker**, Fluent Bit log forwarding, Prometheus and Grafana. The worker reads both sensor log mounts, publishes features/alerts to Kafka and Elasticsearch, and exposes inference counters on port 9101 for Prometheus. Grafana is preconfigured with the Prometheus data source. Sensor capture uses host networking and elevated packet-capture capabilities; enable the `sensors` profile only on a host/interface you are authorized to monitor. The bundled Elasticsearch security-disabled configuration is for local development only, not internet-facing deployment. Prometheus is at localhost:9090 and Grafana at localhost:3000 when the observability profile is enabled. The standalone shell launcher also uses the same inference pipeline; configure `NIDS_SURICATA_EVE` and optionally `NIDS_ZEEK_CONN_LOG` for your host sensor log paths.
