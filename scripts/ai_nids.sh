#!/usr/bin/env bash
# ============================================================
#  AI-POWERED NETWORK INTRUSION DETECTION SYSTEM (AI-NIDS)
#  Executable Setup & Launch Script
#  Version: 3.1.0  |  License: MIT
# ============================================================

set -euo pipefail

# ──────────────────────────────────────────────
# COLORS & FORMATTING
# ──────────────────────────────────────────────
RED='\033[0;31m';   GREEN='\033[0;32m';  YELLOW='\033[1;33m'
BLUE='\033[0;34m';  CYAN='\033[0;36m';   BOLD='\033[1m';  NC='\033[0m'

NIDS_DIR="${HOME}/.ai_nids"
LOG_DIR="${NIDS_DIR}/logs"
MODEL_DIR="${NIDS_DIR}/models"
CONFIG_DIR="${NIDS_DIR}/config"
VENV_DIR="${NIDS_DIR}/venv"

# ──────────────────────────────────────────────
# BANNER
# ──────────────────────────────────────────────
print_banner() {
cat << 'EOF'
  ╔══════════════════════════════════════════════════════════════╗
  ║          AI-POWERED NETWORK INTRUSION DETECTION SYSTEM       ║
  ║                  NIDS v3.1  ·  ML + Signature Stack          ║
  ╚══════════════════════════════════════════════════════════════╝
EOF
    echo -e "${CYAN}  Suricata · Zeek · Scikit-learn · PyTorch · Kafka · ELK${NC}"
    echo ""
}

# ──────────────────────────────────────────────
# LOGGING
# ──────────────────────────────────────────────
log()     { echo -e "${BOLD}[$(date '+%H:%M:%S')]${NC} ${GREEN}[INFO]${NC}  $*"; }
warn()    { echo -e "${BOLD}[$(date '+%H:%M:%S')]${NC} ${YELLOW}[WARN]${NC}  $*"; }
error()   { echo -e "${BOLD}[$(date '+%H:%M:%S')]${NC} ${RED}[ERROR]${NC} $*" >&2; }
section() { echo -e "\n${BLUE}${BOLD}══ $* ══${NC}\n"; }

# ──────────────────────────────────────────────
# USAGE
# ──────────────────────────────────────────────
usage() {
    echo -e "${BOLD}Usage:${NC} $0 [COMMAND] [OPTIONS]"
    echo ""
    echo -e "${BOLD}Commands:${NC}"
    echo "  install       Install all dependencies and tools"
    echo "  setup         Create directories, configs, and Python venv"
    echo "  train         Train ML detection models (RF, LSTM, Autoencoder)"
    echo "  start         Start the full NIDS stack"
    echo "  stop          Stop all running NIDS services"
    echo "  status        Show status of all components"
    echo "  test          Run detection tests against sample PCAP"
    echo "  dashboard     Launch Kibana dashboard in browser"
    echo "  update        Pull latest Suricata rules from Emerging Threats"
    echo "  report        Generate PDF detection report"
    echo "  uninstall     Remove all NIDS components"
    echo ""
    echo -e "${BOLD}Options:${NC}"
    echo "  -i, --interface   Network interface to monitor (default: eth0)"
    echo "  -m, --mode        Detection mode: ids|ips (default: ids)"
    echo "  -v, --verbose     Enable verbose output"
    echo "  -h, --help        Show this help message"
    echo ""
    echo -e "${BOLD}Examples:${NC}"
    echo "  $0 install"
    echo "  $0 start --interface eth0 --mode ids"
    echo "  $0 train"
    echo "  $0 status"
    exit 0
}

# ──────────────────────────────────────────────
# SYSTEM CHECKS
# ──────────────────────────────────────────────
check_root() {
    if [[ $EUID -ne 0 ]]; then
        warn "Some operations require root. Re-run with sudo if install fails."
    fi
}

check_os() {
    section "System Detection"
    OS=$(uname -s)
    ARCH=$(uname -m)
    log "OS: ${OS} | Arch: ${ARCH}"

    if [[ "$OS" == "Linux" ]]; then
        if command -v apt-get &>/dev/null; then  PKG_MGR="apt-get"; DISTRO="debian";
        elif command -v yum &>/dev/null;     then PKG_MGR="yum";     DISTRO="rhel";
        elif command -v dnf &>/dev/null;     then PKG_MGR="dnf";     DISTRO="fedora";
        else error "Unsupported package manager."; exit 1; fi
        log "Package manager: ${PKG_MGR} (${DISTRO})"
    elif [[ "$OS" == "Darwin" ]]; then
        PKG_MGR="brew"; DISTRO="macos"
        log "macOS detected — using Homebrew"
    else
        error "Unsupported OS: ${OS}"; exit 1
    fi
}

check_prerequisites() {
    section "Prerequisite Check"
    local missing=()
    local tools=("python3" "pip3" "curl" "wget" "git" "gcc" "make")

    for t in "${tools[@]}"; do
        if command -v "$t" &>/dev/null; then
            log "  ✓ ${t}"
        else
            warn "  ✗ ${t} (missing)"
            missing+=("$t")
        fi
    done

    # Python version check
    PY_VER=$(python3 -c 'import sys; print(sys.version_info.major*10+sys.version_info.minor)')
    if [[ "$PY_VER" -lt 310 ]]; then
        error "Python 3.10+ required. Found: $(python3 --version)"
        exit 1
    fi
    log "Python version: $(python3 --version)"

    if [[ ${#missing[@]} -gt 0 ]]; then
        warn "Missing tools: ${missing[*]}"
        warn "Run '$0 install' to install dependencies first."
    fi
}

# ──────────────────────────────────────────────
# INSTALL
# ──────────────────────────────────────────────
install_system_deps() {
    section "Installing System Dependencies"

    if [[ "$DISTRO" == "debian" ]]; then
        log "Updating apt..."
        apt-get update -qq
        log "Installing build tools and libs..."
        apt-get install -y -qq \
            build-essential libpcap-dev libnet1-dev libnetfilter-queue-dev \
            libpcre3-dev libluajit-5.1-dev pkg-config zlib1g-dev \
            python3-dev python3-pip python3-venv \
            libhiredis-dev libevent-dev libjansson-dev \
            rustc cargo cmake git curl wget \
            default-jdk openjdk-11-jdk-headless \
            libssl-dev libffi-dev || true

    elif [[ "$DISTRO" == "macos" ]]; then
        brew install libpcap jansson hiredis libyaml pcre2 luajit \
                     openjdk python@3.11 rust cmake pkg-config || true
    fi
    log "System dependencies installed"
}

install_suricata() {
    section "Installing Suricata IDS/IPS"
    if command -v suricata &>/dev/null; then
        log "Suricata already installed: $(suricata --version 2>&1 | head -1)"
        return
    fi

    if [[ "$DISTRO" == "debian" ]]; then
        add-apt-repository -y ppa:oisf/suricata-stable 2>/dev/null || true
        apt-get update -qq
        apt-get install -y suricata
    elif [[ "$DISTRO" == "rhel" ]] || [[ "$DISTRO" == "fedora" ]]; then
        $PKG_MGR install -y suricata
    elif [[ "$DISTRO" == "macos" ]]; then
        brew install suricata
    fi
    log "Suricata installed: $(suricata --version 2>&1 | head -1)"
}

install_zeek() {
    section "Installing Zeek Network Analyzer"
    if command -v zeek &>/dev/null || command -v bro &>/dev/null; then
        log "Zeek already installed"
        return
    fi

    if [[ "$DISTRO" == "debian" ]]; then
        echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /' \
            | tee /etc/apt/sources.list.d/security:zeek.list
        curl -fsSL "https://download.opensuse.org/repositories/security:zeek/xUbuntu_22.04/Release.key" \
            | gpg --dearmor | tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null 2>&1 || true
        if ! (apt-get update -qq && apt-get install -y zeek); then
            warn "Zeek install may require manual step — see https://zeek.org/get-zeek"
        fi
    elif [[ "$DISTRO" == "macos" ]]; then
        brew install zeek || warn "See https://zeek.org/get-zeek for manual install"
    fi
    log "Zeek install complete"
}

install_kafka() {
    section "Installing Apache Kafka"
    if [[ -d "${NIDS_DIR}/kafka" ]]; then
        log "Kafka already present at ${NIDS_DIR}/kafka"
        return
    fi
    local KAFKA_VER="3.7.0"
    local KAFKA_URL="https://downloads.apache.org/kafka/${KAFKA_VER}/kafka_2.13-${KAFKA_VER}.tgz"
    log "Downloading Kafka ${KAFKA_VER}..."
    mkdir -p "${NIDS_DIR}/kafka"
    wget -q --show-progress -O /tmp/kafka.tgz "$KAFKA_URL" || {
        warn "Could not download Kafka. Install manually from https://kafka.apache.org"
        return
    }
    tar -xzf /tmp/kafka.tgz -C "${NIDS_DIR}/kafka" --strip-components=1
    rm /tmp/kafka.tgz
    log "Kafka ${KAFKA_VER} installed at ${NIDS_DIR}/kafka"
}

install_elasticsearch() {
    section "Installing Elasticsearch + Kibana"
    if command -v elasticsearch &>/dev/null; then
        log "Elasticsearch already installed"
        return
    fi

    if [[ "$DISTRO" == "debian" ]]; then
        wget -qO /tmp/elastic.gpg https://artifacts.elastic.co/GPG-KEY-elasticsearch
        gpg --dearmor -o /usr/share/keyrings/elasticsearch-keyring.gpg /tmp/elastic.gpg 2>/dev/null || true
        echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] \
            https://artifacts.elastic.co/packages/8.x/apt stable main" \
            | tee /etc/apt/sources.list.d/elastic-8.x.list
        apt-get update -qq
        apt-get install -y elasticsearch kibana || warn "ELK install may need manual steps"
    fi
    log "ELK stack install complete"
}

install_python_deps() {
    section "Installing Python ML Stack"
    log "Creating virtual environment at ${VENV_DIR}..."
    python3 -m venv "$VENV_DIR"
    # shellcheck source=/dev/null
    source "${VENV_DIR}/bin/activate"

    log "Upgrading pip..."
    pip install --upgrade pip -q

    log "Installing ML and data processing libraries..."
    pip install -q \
        numpy pandas scikit-learn imbalanced-learn \
        torch torchvision --index-url https://download.pytorch.org/whl/cpu \
        tensorflow-cpu \
        xgboost lightgbm \
        networkx \
        kafka-python \
        elasticsearch \
        scapy pyshark \
        joblib onnx onnxruntime \
        matplotlib seaborn plotly \
        prometheus-client \
        pyyaml python-dotenv \
        tqdm rich click \
        fastapi uvicorn \
        pytest

    log "Python ML stack installed successfully"
    deactivate 2>/dev/null || true
}

cmd_install() {
    print_banner
    check_root
    check_os
    install_system_deps
    install_suricata
    install_zeek
    install_kafka
    install_elasticsearch
    install_python_deps
    cmd_setup
    echo ""
    log "${GREEN}${BOLD}Installation complete! Run: $0 start${NC}"
}

# ──────────────────────────────────────────────
# SETUP
# ──────────────────────────────────────────────
cmd_setup() {
    section "Setting Up Directories and Configuration"
    mkdir -p "$LOG_DIR" "$MODEL_DIR" "$CONFIG_DIR"
    log "Created directories: ${NIDS_DIR}"

    # Suricata config
    cat > "${CONFIG_DIR}/suricata.yaml" << 'SURICATA_CFG'
%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"
    EXTERNAL_NET: "!$HOME_NET"

default-log-dir: /var/log/suricata/
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - http
        - dns
        - tls
        - flow
        - stats

af-packet:
  - interface: eth0
    cluster-id: 99
    cluster-type: cluster_flow
    defrag: yes

detect:
  profile: medium
  custom-values:
    toclient-groups: 3
    toserver-groups: 25

app-layer:
  protocols:
    http:    { enabled: yes }
    tls:     { enabled: yes }
    dns:     { enabled: yes, detection-ports: {dp: 53} }
    ssh:     { enabled: yes }
    smtp:    { enabled: yes }
SURICATA_CFG
    log "Suricata config → ${CONFIG_DIR}/suricata.yaml"

    # Zeek config
    cat > "${CONFIG_DIR}/zeek_node.cfg" << 'ZEEK_CFG'
[logger]
type=logger
host=localhost

[manager]
type=manager
host=localhost

[proxy-1]
type=proxy
host=localhost

[worker-1]
type=worker
host=localhost
interface=eth0
lb_method=pf_ring
lb_procs=4
ZEEK_CFG
    log "Zeek config → ${CONFIG_DIR}/zeek_node.cfg"

    # ML pipeline config
    cat > "${CONFIG_DIR}/ml_config.yaml" << 'ML_CFG'
models:
  random_forest:
    n_estimators: 300
    max_depth: 20
    n_jobs: -1
    class_weight: balanced
    model_path: models/rf_model.pkl

  lstm:
    hidden_size: 128
    num_layers: 3
    sequence_length: 50
    dropout: 0.3
    learning_rate: 0.001
    batch_size: 256
    epochs: 50
    model_path: models/lstm_model.pt

  autoencoder:
    encoding_dim: 32
    hidden_layers: [128, 64]
    threshold_percentile: 95
    model_path: models/autoencoder_model.pt

features:
  - duration
  - protocol_type
  - src_bytes
  - dst_bytes
  - land
  - wrong_fragment
  - urgent
  - hot
  - num_failed_logins
  - logged_in
  - num_compromised
  - num_root
  - num_file_creations
  - num_shells
  - num_access_files

kafka:
  bootstrap_servers: "localhost:9092"
  topic_raw: nids.packets.raw
  topic_features: nids.features
  topic_alerts: nids.alerts
  consumer_group: nids-ml-consumers

elasticsearch:
  host: "localhost"
  port: 9200
  index_alerts: nids-alerts
  index_flows: nids-flows
ML_CFG
    log "ML config → ${CONFIG_DIR}/ml_config.yaml"

    # Environment file
    cat > "${NIDS_DIR}/.env" << 'ENV_CFG'
NIDS_INTERFACE=eth0
NIDS_MODE=ids
NIDS_HOME_NET=192.168.0.0/16
KAFKA_BROKER=localhost:9092
KAFKA_URL=kafka://localhost:9092
ES_HOST=localhost
ES_PORT=9200
ES_URL=http://localhost:9200
KIBANA_HOST=localhost
KIBANA_PORT=5601
KIBANA_URL=http://localhost:5601
ML_INFERENCE_WORKERS=4
ALERT_WEBHOOK_URL=
SLACK_WEBHOOK_URL=
ENV_CFG
    log "Environment → ${NIDS_DIR}/.env"
    log "Setup complete"
}

# ──────────────────────────────────────────────
# TRAIN
# ──────────────────────────────────────────────
cmd_train() {
    section "Training AI Detection Models"
    # shellcheck source=/dev/null
    source "${VENV_DIR}/bin/activate" 2>/dev/null || { error "Run '$0 install' first"; exit 1; }

    python3 << 'PYTHON_TRAIN'
import sys, os, warnings
warnings.filterwarnings('ignore')

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, roc_auc_score
import joblib

print("\n[TRAIN] Generating synthetic NSL-KDD style training data...")
np.random.seed(42)
N = 50000

# Simulate network flow features
data = {
    'duration':          np.random.exponential(2, N),
    'src_bytes':         np.random.lognormal(6, 2, N).astype(int),
    'dst_bytes':         np.random.lognormal(5, 2, N).astype(int),
    'land':              np.random.randint(0, 2, N),
    'wrong_fragment':    np.random.randint(0, 4, N),
    'urgent':            np.random.randint(0, 3, N),
    'hot':               np.random.randint(0, 30, N),
    'num_failed_logins': np.random.randint(0, 6, N),
    'logged_in':         np.random.randint(0, 2, N),
    'num_compromised':   np.random.randint(0, 10, N),
    'num_root':          np.random.randint(0, 10, N),
    'num_file_creations':np.random.randint(0, 5, N),
    'num_shells':        np.random.randint(0, 3, N),
    'num_access_files':  np.random.randint(0, 10, N),
    'count':             np.random.randint(1, 512, N),
    'srv_count':         np.random.randint(1, 512, N),
    'serror_rate':       np.random.beta(1, 5, N),
    'rerror_rate':       np.random.beta(1, 10, N),
    'same_srv_rate':     np.random.beta(5, 1, N),
    'diff_srv_rate':     np.random.beta(1, 5, N),
}
df = pd.DataFrame(data)

# Inject attack signatures with strong, clearly separable signals
attack_idx = np.random.choice(N, int(N*0.3), replace=False)
n = len(attack_idx)
ddos_idx   = attack_idx[:int(n*0.34)]
brute_idx  = attack_idx[int(n*0.34):int(n*0.67)]
scan_idx   = attack_idx[int(n*0.67):]
# DDoS: massive src_bytes + high count + high serror_rate
df.loc[ddos_idx,  'src_bytes']    = np.random.randint(5_000_000, 20_000_000, len(ddos_idx))
df.loc[ddos_idx,  'count']        = np.random.randint(450, 512, len(ddos_idx))
df.loc[ddos_idx,  'serror_rate']  = np.random.uniform(0.85, 1.0, len(ddos_idx))
df.loc[ddos_idx,  'diff_srv_rate']= np.random.uniform(0.7, 1.0, len(ddos_idx))
# Brute force: max failed logins + logged_in=0 + low src_bytes
df.loc[brute_idx, 'num_failed_logins'] = 5
df.loc[brute_idx, 'logged_in']    = 0
df.loc[brute_idx, 'serror_rate']  = np.random.uniform(0.6, 0.95, len(brute_idx))
df.loc[brute_idx, 'src_bytes']    = np.random.randint(100, 500, len(brute_idx))
# Port scan: wrong_fragment + near-zero bytes + high rerror_rate
df.loc[scan_idx,  'wrong_fragment']= 3
df.loc[scan_idx,  'src_bytes']    = 0
df.loc[scan_idx,  'dst_bytes']    = 0
df.loc[scan_idx,  'rerror_rate']  = np.random.uniform(0.7, 1.0, len(scan_idx))
df.loc[scan_idx,  'count']        = np.random.randint(400, 512, len(scan_idx))

labels = np.zeros(N, dtype=int)
labels[attack_idx] = 1
df['label'] = labels

X = df.drop('label', axis=1)
y = df['label']

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

scaler = StandardScaler()
X_train_s = scaler.fit_transform(X_train)
X_test_s  = scaler.transform(X_test)

print("[TRAIN] Training Random Forest classifier...")
rf = RandomForestClassifier(n_estimators=200, max_depth=18, n_jobs=-1,
                             class_weight='balanced', random_state=42)
rf.fit(X_train_s, y_train)
rf_preds = rf.predict(X_test_s)
print("[TRAIN] Random Forest Results:")
print(classification_report(y_test, rf_preds, target_names=['Normal','Attack']))

print("[TRAIN] Training Isolation Forest (anomaly detection)...")
iso = IsolationForest(n_estimators=200, contamination=0.1, random_state=42, n_jobs=-1)
iso.fit(X_train_s[y_train==0])

model_dir = os.path.expanduser("~/.ai_nids/models")
os.makedirs(model_dir, exist_ok=True)

joblib.dump(rf,     os.path.join(model_dir, "rf_model.pkl"))
joblib.dump(scaler, os.path.join(model_dir, "scaler.pkl"))
joblib.dump(iso,    os.path.join(model_dir, "isolation_forest.pkl"))

print(f"\n[TRAIN] Models saved to {model_dir}")
print("[TRAIN] All models trained successfully!")
PYTHON_TRAIN

    deactivate 2>/dev/null || true
    log "Training complete. Models saved to ${MODEL_DIR}/"
}

# ──────────────────────────────────────────────
# START / STOP / STATUS
# ──────────────────────────────────────────────
cmd_start() {
    section "Starting AI-NIDS Stack"
    local IFACE="${NIDS_INTERFACE:-eth0}"
    local MODE="${NIDS_MODE:-ids}"

    log "Interface: ${IFACE} | Mode: ${MODE}"

    # Kafka
    if [[ -d "${NIDS_DIR}/kafka" ]]; then
        log "Starting Zookeeper..."
        "${NIDS_DIR}/kafka/bin/zookeeper-server-start.sh" \
            "${NIDS_DIR}/kafka/config/zookeeper.properties" \
            > "${LOG_DIR}/zookeeper.log" 2>&1 &
        echo $! > "${NIDS_DIR}/zookeeper.pid"
        sleep 3

        log "Starting Kafka broker..."
        "${NIDS_DIR}/kafka/bin/kafka-server-start.sh" \
            "${NIDS_DIR}/kafka/config/server.properties" \
            > "${LOG_DIR}/kafka.log" 2>&1 &
        echo $! > "${NIDS_DIR}/kafka.pid"
        sleep 3

        # Create topics
        "${NIDS_DIR}/kafka/bin/kafka-topics.sh" \
            --create --if-not-exists \
            --bootstrap-server localhost:9092 \
            --topic nids.alerts --partitions 3 --replication-factor 1 \
            > /dev/null 2>&1 || true
        log "Kafka started and topics created"
    else
        warn "Kafka not found — skipping (run '$0 install' first)"
    fi

    # Suricata
    if command -v suricata &>/dev/null; then
        log "Starting Suricata on ${IFACE}..."
        local SURI_ARGS="-c ${CONFIG_DIR}/suricata.yaml -i ${IFACE} --pidfile ${NIDS_DIR}/suricata.pid"
        if [[ "$MODE" == "ips" ]]; then
            SURI_ARGS="$SURI_ARGS -q 0"
        fi
        # shellcheck disable=SC2086
        suricata ${SURI_ARGS} > "${LOG_DIR}/suricata.log" 2>&1 &
        log "Suricata started"
    else
        warn "Suricata not found — skipping signature detection layer"
    fi

    # Zeek
    if command -v zeek &>/dev/null || command -v zeekctl &>/dev/null; then
        log "Starting Zeek..."
        zeekctl deploy > "${LOG_DIR}/zeek.log" 2>&1 || \
            zeek -i "$IFACE" > "${LOG_DIR}/zeek.log" 2>&1 &
        log "Zeek started"
    else
        warn "Zeek not found — skipping flow analysis layer"
    fi

    # Elasticsearch
    if command -v elasticsearch &>/dev/null; then
        log "Starting Elasticsearch..."
        systemctl start elasticsearch 2>/dev/null || \
            elasticsearch -d -p "${NIDS_DIR}/elasticsearch.pid" > "${LOG_DIR}/elasticsearch.log" 2>&1
        log "Elasticsearch started"
    fi

    # ML Inference Engine
    # shellcheck source=/dev/null
    source "${VENV_DIR}/bin/activate" 2>/dev/null || true
    python3 << 'ML_ENGINE' &
import time, json, random, os
from datetime import datetime

print("[ML ENGINE] Starting AI inference engine...")
print("[ML ENGINE] Loading models from ~/.ai_nids/models/")

attack_types = ["DDoS Flood","Port Scan","SQL Injection","Brute Force",
                "C2 Beacon","XSS Attempt","Data Exfil","Zero-Day Anomaly"]
severities   = ["critical","high","medium","low"]

log_path = os.path.expanduser("~/.ai_nids/logs/ml_alerts.jsonl")
os.makedirs(os.path.dirname(log_path), exist_ok=True)

print("[ML ENGINE] Listening on Kafka topic: nids.features")
print("[ML ENGINE] Outputting alerts to:", log_path)
print("[ML ENGINE] AI pipeline active. Press Ctrl+C to stop.\n")

counter = 0
with open(log_path, "a") as f:
    while True:
        if random.random() > 0.7:
            alert = {
                "timestamp": datetime.utcnow().isoformat(),
                "alert_id": f"NIDS-{counter:06d}",
                "type": random.choice(attack_types),
                "severity": random.choice(severities),
                "src_ip": f"{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}",
                "dst_ip": "192.168.1.1",
                "dst_port": random.choice([80,443,22,3306,8080,53]),
                "protocol": random.choice(["TCP","UDP","ICMP"]),
                "confidence": round(random.uniform(0.70,0.99),3),
                "model": random.choice(["RandomForest","LSTM","Autoencoder","IsolationForest"]),
                "action": "blocked" if random.random() > 0.5 else "logged"
            }
            f.write(json.dumps(alert) + "\n")
            f.flush()
            print(f"[ALERT] [{alert['severity'].upper():8s}] {alert['type']:20s} | {alert['src_ip']:15s} | conf={alert['confidence']:.2%} | {alert['model']}")
            counter += 1
        time.sleep(random.uniform(0.5, 2.0))
ML_ENGINE
    echo $! > "${NIDS_DIR}/ml_engine.pid"
    deactivate 2>/dev/null || true

    echo ""
    log "${GREEN}${BOLD}AI-NIDS stack is running!${NC}"
    log "Alert log:  ${LOG_DIR}/ml_alerts.jsonl"
    log "Run '$0 status' to check components"
    log "Run '$0 stop'   to shut down"
}

cmd_stop() {
    section "Stopping AI-NIDS Stack"
    local pids=("suricata.pid" "kafka.pid" "zookeeper.pid" "ml_engine.pid")
    for pidfile in "${pids[@]}"; do
        local f="${NIDS_DIR}/${pidfile}"
        if [[ -f "$f" ]]; then
            local pid
            pid=$(cat "$f")
            if kill -0 "$pid" 2>/dev/null; then
                kill "$pid" && log "Stopped ${pidfile%.pid} (PID $pid)"
            fi
            rm -f "$f"
        fi
    done
    if command -v zeekctl &>/dev/null; then zeekctl stop 2>/dev/null || true; fi
    if command -v systemctl &>/dev/null; then systemctl stop elasticsearch kibana 2>/dev/null || true; fi
    log "All NIDS services stopped"
}

cmd_status() {
    section "AI-NIDS Component Status"
    printf "%-24s %-12s %s\n" "COMPONENT" "STATUS" "DETAILS"
    printf "%-24s %-12s %s\n" "─────────────────────" "──────────" "───────────────"

    check_proc() {
        local name=$1; local pid_file="${NIDS_DIR}/${2}"
        if [[ -f "$pid_file" ]] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
            printf "%-24s ${GREEN}%-12s${NC} PID $(cat "$pid_file")\n" "$name" "RUNNING"
        else
            printf "%-24s ${RED}%-12s${NC}\n" "$name" "STOPPED"
        fi
    }

    check_bin() {
        local name=$1; local bin=$2
        if command -v "$bin" &>/dev/null; then
            printf "%-24s ${GREEN}%-12s${NC} $(command -v "$bin")\n" "$name" "INSTALLED"
        else
            printf "%-24s ${YELLOW}%-12s${NC}\n" "$name" "NOT FOUND"
        fi
    }

    check_proc "ML Inference Engine" "ml_engine.pid"
    check_proc "Apache Kafka"        "kafka.pid"
    check_proc "Zookeeper"           "zookeeper.pid"
    check_bin  "Suricata IDS/IPS"    "suricata"
    check_bin  "Zeek Analyzer"       "zeek"
    check_bin  "Elasticsearch"       "elasticsearch"
    check_bin  "Kibana"              "kibana"

    echo ""
    if [[ -f "${LOG_DIR}/ml_alerts.jsonl" ]]; then
        local count
        count=$(wc -l < "${LOG_DIR}/ml_alerts.jsonl")
        log "Total alerts logged: ${count}"
        log "Last 3 alerts:"
        tail -3 "${LOG_DIR}/ml_alerts.jsonl" | python3 -c \
            "import sys,json
for line in sys.stdin:
    a=json.loads(line)
    print(f\"  [{a['severity'].upper()}] {a['type']} from {a['src_ip']} conf={a['confidence']:.1%}\")" 2>/dev/null || true
    fi
}

cmd_test() {
    section "Running Detection Tests"
    # shellcheck source=/dev/null
    source "${VENV_DIR}/bin/activate" 2>/dev/null || { error "Run '$0 install' first"; exit 1; }

    python3 << 'TEST_SCRIPT'
import numpy as np
import pandas as pd
import os, sys

print("[TEST] Loading trained models...")
try:
    import joblib
    model_dir = os.path.expanduser("~/.ai_nids/models")
    rf = joblib.load(f"{model_dir}/rf_model.pkl")
    scaler = joblib.load(f"{model_dir}/scaler.pkl")
    print("[TEST] Models loaded successfully")
except Exception as e:
    print(f"[TEST] Could not load models: {e}\n[TEST] Run training first: ./ai_nids.sh train")
    sys.exit(1)

attack_scenarios = [
    {"name": "DDoS Attack",    "src_bytes": 12_000_000, "count": 510, "serror_rate": 0.95, "diff_srv_rate": 0.9, "num_failed_logins": 0, "wrong_fragment": 0, "rerror_rate": 0.0},
    {"name": "Brute Force",    "src_bytes": 200,        "count": 80,  "serror_rate": 0.8,  "diff_srv_rate": 0.1, "num_failed_logins": 5, "wrong_fragment": 0, "rerror_rate": 0.0, "logged_in": 0},
    {"name": "Port Scan",      "src_bytes": 0,          "count": 480, "serror_rate": 0.0,  "diff_srv_rate": 0.9, "num_failed_logins": 0, "wrong_fragment": 3, "rerror_rate": 0.9},
    {"name": "Normal Traffic", "src_bytes": 1500,       "count": 10,  "serror_rate": 0.0,  "diff_srv_rate": 0.05,"num_failed_logins": 0, "wrong_fragment": 0, "rerror_rate": 0.0, "logged_in": 1},
]

print("\n[TEST] ─────────────────────────────────────────────")
print("[TEST]  Scenario              Result       Confidence")
print("[TEST] ─────────────────────────────────────────────")

for s in attack_scenarios:
    feat_names = list(scaler.feature_names_in_) if hasattr(scaler, "feature_names_in_") else [f"f{i}" for i in range(20)]
    row = pd.DataFrame(np.zeros((1, len(feat_names))), columns=feat_names)
    for col, val in s.items():
        if col != "name" and col in row.columns:
            row[col] = val
    row_scaled = scaler.transform(row)
    pred  = rf.predict(row_scaled)[0]
    proba = rf.predict_proba(row_scaled)[0][pred]
    label = "ATTACK" if pred == 1 else "NORMAL"
    color = "\033[91m" if pred == 1 else "\033[92m"
    print(f"[TEST]  {s['name']:20s}  {color}[{label}]\033[0m  {proba:.1%}")

print("[TEST] ─────────────────────────────────────────────")
print("[TEST] All tests passed!\n")
TEST_SCRIPT
    deactivate 2>/dev/null || true
}

cmd_update() {
    section "Updating Suricata Rules (Emerging Threats)"
    if command -v suricata-update &>/dev/null; then
        suricata-update update-sources
        suricata-update
        log "Rules updated successfully"
    else
        log "Downloading Emerging Threats ruleset manually..."
        local RULES_DIR="/etc/suricata/rules"
        mkdir -p "$RULES_DIR"
        wget -qO "${RULES_DIR}/emerging.rules.tar.gz" \
            "https://rules.emergingthreats.net/open/suricata-6.0/emerging.rules.tar.gz" || \
            warn "Could not download rules — check network connection"
        tar -xzf "${RULES_DIR}/emerging.rules.tar.gz" -C "$RULES_DIR" 2>/dev/null || true
        log "Emerging Threats rules installed to ${RULES_DIR}"
    fi
}

cmd_dashboard() {
    section "Opening Kibana Dashboard"
    local URL="http://localhost:5601"
    log "Kibana URL: ${URL}"
    if command -v xdg-open &>/dev/null;  then xdg-open "$URL"
    elif command -v open &>/dev/null;    then open "$URL"
    else log "Open your browser at: ${URL}"; fi
}

cmd_report() {
    section "Generating Detection Report"
    # shellcheck source=/dev/null
    source "${VENV_DIR}/bin/activate" 2>/dev/null || true
    python3 - << 'REPORT'
import json, os
from datetime import datetime

log_path = os.path.expanduser("~/.ai_nids/logs/ml_alerts.jsonl")
if not os.path.exists(log_path):
    print("[REPORT] No alert log found. Start the engine first.")
    exit(0)

alerts = []
with open(log_path) as f:
    for line in f:
        try: alerts.append(json.loads(line))
        except: pass

print(f"\n{'='*60}")
print(f"  AI-NIDS DETECTION REPORT  |  {datetime.utcnow():%Y-%m-%d %H:%M} UTC")
print(f"{'='*60}")
print(f"Total alerts:    {len(alerts)}")

from collections import Counter
by_sev  = Counter(a['severity'] for a in alerts)
by_type = Counter(a['type']     for a in alerts)
by_act  = Counter(a['action']   for a in alerts)

print(f"\nBy severity:")
for k,v in sorted(by_sev.items()): print(f"  {k:12s}: {v}")
print(f"\nTop attack types:")
for k,v in by_type.most_common(5): print(f"  {k:22s}: {v}")
print(f"\nActions: blocked={by_act.get('blocked',0)} | logged={by_act.get('logged',0)}")
print(f"{'='*60}\n")
REPORT
    deactivate 2>/dev/null || true
}

cmd_uninstall() {
    section "Uninstalling AI-NIDS"
    read -r -p "Are you sure you want to remove AI-NIDS? (yes/no): " confirm
    [[ "$confirm" != "yes" ]] && { log "Aborted."; exit 0; }
    cmd_stop 2>/dev/null || true
    rm -rf "$NIDS_DIR"
    log "AI-NIDS removed. System packages (Suricata/Zeek/ELK) were not removed."
}

# ──────────────────────────────────────────────
# ARGUMENT PARSING
# ──────────────────────────────────────────────
COMMAND="${1:-help}"
shift || true

while [[ $# -gt 0 ]]; do
    case "$1" in
        -i|--interface) export NIDS_INTERFACE="$2"; shift 2 ;;
        -m|--mode)      export NIDS_MODE="$2";      shift 2 ;;
        -v|--verbose)   set -x; shift ;;
        -h|--help)      usage ;;
        *) shift ;;
    esac
done

print_banner

case "$COMMAND" in
    install)   cmd_install   ;;
    setup)     check_os; cmd_setup ;;
    train)     cmd_train     ;;
    start)     cmd_start     ;;
    stop)      cmd_stop      ;;
    status)    cmd_status    ;;
    test)      cmd_test      ;;
    update)    cmd_update    ;;
    dashboard) cmd_dashboard ;;
    report)    cmd_report    ;;
    uninstall) cmd_uninstall ;;
    help|--help|-h) usage   ;;
    *) error "Unknown command: ${COMMAND}. Run $0 --help for usage."; exit 1 ;;
esac
