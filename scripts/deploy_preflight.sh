#!/usr/bin/env bash
# Read-only deployment preflight. Does not start containers or capture traffic.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ENV_FILE="${NIDS_ENV_FILE:-.env}"
MODEL_DIR="${NIDS_MODEL_PATH:-./models}"
INTERFACE="${NIDS_INTERFACE:-eth0}"
DATASET=""

usage() {
  cat <<'EOF'
Usage: scripts/deploy_preflight.sh [--dataset LABELED.csv] [--interface IFACE] [--model-dir DIR]

Read-only checks for a Linux Docker Compose deployment. It never starts services,
changes permissions, trains a model, or enables packet capture.
EOF
}

while (($#)); do
  case "$1" in
    --dataset) DATASET="${2:?missing dataset path}"; shift 2 ;;
    --interface) INTERFACE="${2:?missing interface}"; shift 2 ;;
    --model-dir) MODEL_DIR="${2:?missing model directory}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

failures=0
check() {
  if "$@"; then printf 'PASS  %s\n' "${CHECK_LABEL:-check}"
  else printf 'FAIL  %s\n' "${CHECK_LABEL:-check}"; failures=$((failures + 1))
  fi
}
need_file() { [[ -f "$1" ]]; }
need_cmd() { command -v "$1" >/dev/null 2>&1; }

CHECK_LABEL="Linux host"; check test -d /sys/class/net
CHECK_LABEL="Docker CLI"; check need_cmd docker
if command -v docker >/dev/null 2>&1; then
  CHECK_LABEL="Docker Compose plugin"; check docker compose version
fi
CHECK_LABEL="Compose file"; check need_file docker-compose.yml
CHECK_LABEL="Environment file ($ENV_FILE)"; check need_file "$ENV_FILE"
CHECK_LABEL="Selected interface ($INTERFACE)"
if [[ -d "/sys/class/net/$INTERFACE" ]]; then
  printf 'PASS  %s\n' "$CHECK_LABEL"
else
  printf 'FAIL  %s\n' "$CHECK_LABEL"; failures=$((failures + 1))
fi

if [[ -f "$ENV_FILE" ]]; then
  CHECK_LABEL="Environment file permissions (no group/other access)"
  if python3 - "$ENV_FILE" <<'PY'
import pathlib, stat, sys
path = pathlib.Path(sys.argv[1])
if path.is_symlink():
    raise SystemExit("environment file must not be a symlink")
mode = stat.S_IMODE(path.stat().st_mode)
if mode & 0o077:
    raise SystemExit(f"{path} permissions are {mode:04o}; run chmod 600 {path}")
PY
  then printf 'PASS  %s\n' "$CHECK_LABEL"
  else printf 'FAIL  %s\n' "$CHECK_LABEL"; failures=$((failures + 1)); fi

  CHECK_LABEL="API role tokens and exact CORS origins"
  if python3 - "$ENV_FILE" <<'PY'
import json, sys
path = sys.argv[1]
values = {}
for raw in open(path, encoding="utf-8"):
    line = raw.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, value = line.split("=", 1)
    values[key] = value
try:
    tokens = json.loads(values["NIDS_API_TOKENS"])
except Exception as exc:
    raise SystemExit(f"invalid NIDS_API_TOKENS JSON: {exc}")
roles = {"viewer", "analyst", "operator", "admin"}
if not isinstance(tokens, dict) or set(tokens.values()) != roles:
    raise SystemExit("NIDS_API_TOKENS must map four distinct tokens to viewer, analyst, operator and admin")
keys = list(tokens)
if len(set(keys)) != 4 or any(len(k) < 32 or "replace" in k.lower() for k in keys):
    raise SystemExit("each role needs a unique high-entropy token of at least 32 characters")
origins = [item.strip() for item in values.get("NIDS_CORS_ORIGINS", "").split(",") if item.strip()]
if not origins or any("*" in origin or origin.lower() == "null" for origin in origins):
    raise SystemExit("NIDS_CORS_ORIGINS must contain explicit origins and must not allow wildcards or null")
PY
  then printf 'PASS  %s\n' "$CHECK_LABEL"
  else printf 'FAIL  %s\n' "$CHECK_LABEL"; failures=$((failures + 1)); fi
fi

for artifact in rf_model.pkl scaler.pkl model_metadata.json; do
  CHECK_LABEL="Model artifact $MODEL_DIR/$artifact"
  if [[ -f "$MODEL_DIR/$artifact" ]]; then printf 'PASS  %s\n' "$CHECK_LABEL"
  else printf 'FAIL  %s\n' "$CHECK_LABEL"; failures=$((failures + 1)); fi
done

if [[ -n "$DATASET" ]]; then
  CHECK_LABEL="Labeled dataset schema ($DATASET)"
  if python3 - "$DATASET" <<'PY'
import csv, sys
path = sys.argv[1]
try:
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = set(reader.fieldnames or [])
        required = {
            "duration", "protocol_type", "src_bytes", "dst_bytes", "src_packets",
            "dst_packets", "src_port", "dst_port", "count", "srv_count",
            "serror_rate", "rerror_rate", "same_srv_rate", "diff_srv_rate",
            "tcp_syn", "tcp_ack", "tcp_rst", "tcp_fin", "service_http",
            "service_dns", "true_label"
        }
        missing = sorted(required - fields)
        if missing:
            raise SystemExit("missing columns: " + ", ".join(missing))
        counts = {0: 0, 1: 0}
        rows = 0
        for row in reader:
            label = int(row["true_label"])
            if label not in counts:
                raise SystemExit("true_label must contain only 0 and 1")
            counts[label] += 1
            rows += 1
        if rows < 20 or min(counts.values()) < 5:
            raise SystemExit(f"need >=20 rows and >=5 per class; found rows={rows}, labels={counts}")
except (OSError, ValueError) as exc:
    raise SystemExit(str(exc))
print(f"rows={rows}, labels={counts}")
PY
  then printf 'PASS  %s\n' "$CHECK_LABEL"
  else printf 'FAIL  %s\n' "$CHECK_LABEL"; failures=$((failures + 1)); fi
fi

if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 && [[ -f docker-compose.yml && -f "$ENV_FILE" ]]; then
  CHECK_LABEL="Docker Compose interpolation/configuration"
  if docker compose --env-file "$ENV_FILE" -f docker-compose.yml config --quiet; then
    printf 'PASS  %s\n' "$CHECK_LABEL"
  else
    printf 'FAIL  %s\n' "$CHECK_LABEL"; failures=$((failures + 1))
  fi
else
  echo "SKIP  Docker Compose config (Docker, Compose, compose file, or env file unavailable)"
fi

if ((failures)); then
  printf '\nPreflight failed: %d check(s). No services were changed.\n' "$failures" >&2
  exit 1
fi
printf '\nPreflight passed. This does not prove sensor capture, model quality, or production security.\n'
