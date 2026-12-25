REPO_ROOT := $(CURDIR)
VENV := $(REPO_ROOT)/.venv
PYTHON := $(VENV)/bin/python
PIP := $(VENV)/bin/pip
UVICORN := $(VENV)/bin/uvicorn
PYINSTALLER := $(VENV)/bin/pyinstaller
APP_MODULE := src.nids_api:app
HOST ?= 127.0.0.1
PORT := 27000
SERVICE_USER_DIR := $(HOME)/.config/systemd/user
SERVICE_FILE := $(SERVICE_USER_DIR)/ai_nids_api.service
PYTHON_BIN := $(shell command -v python3 || true)

.PHONY: all venv install compile run dashboard cli gui gui-standalone service-install service-start service-stop service-reload clean

all: install

$(VENV)/bin/python:
	@if [ -z "$(PYTHON_BIN)" ]; then \
		echo "Error: python3 not found. Please install Python 3.10+ or provide a compatible interpreter (pyenv recommended)."; \
		exit 1; \
	fi
	@if [ ! -d "$(VENV)" ]; then \
		echo "Creating virtual environment..."; \
		"$(PYTHON_BIN)" -m venv "$(VENV)"; \
	else \
		echo "Virtual environment already exists at $(VENV)"; \
	fi

venv: $(VENV)/bin/python

$(VENV)/.installed: $(VENV)/bin/python
	@echo "Installing dependencies..."
	"$(PIP)" install --upgrade pip
	"$(PIP)" install -r config/requirements.txt
	@touch "$(VENV)/.installed"

install: $(VENV)/.installed

compile: install
	"$(PYINSTALLER)" --onefile --name nids_api --distpath dist scripts/nids_api_launcher.py

run: install
	"$(PYTHON)" -m compileall src/nids_api.py
	"$(UVICORN)" src.nids_api:app --host $(HOST) --port $(PORT) --reload

service-install: install
	mkdir -p "$(SERVICE_USER_DIR)"
	cat > "$(SERVICE_FILE)" <<EOF
	[Unit]
	Description=AI NIDS REST API
	After=network.target
	
	[Service]
	Type=simple
	WorkingDirectory=$(REPO_ROOT)
	ExecStart=$(VENV)/bin/uvicorn $(APP_MODULE) --host $(HOST) --port $(PORT)
	Restart=on-failure
	Environment=PYTHONUNBUFFERED=1
	
	[Install]
	WantedBy=default.target
	EOF
	systemctl --user daemon-reload
	systemctl --user enable --now ai_nids_api.service

service-start:
	systemctl --user start ai_nids_api.service

service-stop:
	systemctl --user stop ai_nids_api.service

service-reload:
	systemctl --user daemon-reload

dashboard: install
	"$(VENV)/bin/python" scripts/nids_cli_dashboard.py

gui: install
	@echo "Starting NIDS API + GUI Dashboard..."
	@echo "API:  http://localhost:27000"
	@echo "GUI:  http://localhost:27000/gui"
	@echo "Docs: http://localhost:27000/docs"
	"$(UVICORN)" src.nids_api:app --host $(HOST) --port $(PORT) --reload

gui-standalone:
	@echo "Starting standalone GUI Dashboard (no API key required)..."
	@echo "GUI: http://localhost:27000"
	python3 scripts/nids_gui_standalone.py

clean:
	rm -rf "$(VENV)" dist build __pycache__
cli: install
	"$(VENV)/bin/python" scripts/nids_simple_cli.py
