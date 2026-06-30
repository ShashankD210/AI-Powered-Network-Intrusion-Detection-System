#!/bin/bash
# AI-NIDS REST API Launcher for Linux
# Standalone executable wrapper for the NIDS API
# Runs completely locally without external dependencies

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${SCRIPT_DIR}/.."
VENV_DIR="${REPO_ROOT}/.venv"
PYTHON_BIN="${VENV_DIR}/bin/python3"

# Check if venv exists
if [[ ! -f "${PYTHON_BIN}" ]]; then
    echo "Error: Python virtual environment not found at ${VENV_DIR}"
    echo "Please run: make install"
    exit 1
fi

# Display banner
cat << 'EOF'
╔══════════════════════════════════════════════════════════════╗
║          AI-NIDS REST API — Local Standalone Server          ║
║          Running on: http://localhost:8000                    ║
║          Swagger UI: http://localhost:8000/docs               ║
║          ReDoc: http://localhost:8000/redoc                   ║
╚══════════════════════════════════════════════════════════════╝
EOF

# Launch the API using the venv python
cd "${REPO_ROOT}"
exec "${PYTHON_BIN}" scripts/nids_api_launcher.py "$@"
