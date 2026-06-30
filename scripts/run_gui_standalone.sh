#!/bin/bash
# AI-NIDS Standalone GUI Dashboard Launcher
# Runs completely locally without API key or backend dependencies

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${SCRIPT_DIR}/.."

cat << 'EOF'
╔══════════════════════════════════════════════════════════════╗
║        AI-NIDS Standalone GUI Dashboard                  ║
║        Running on: http://localhost:27000                 ║
║        No API key required - demo/mock mode                ║
╚══════════════════════════════════════════════════════════════╝
EOF

cd "${REPO_ROOT}"
exec python3 scripts/nids_gui_standalone.py "$@"