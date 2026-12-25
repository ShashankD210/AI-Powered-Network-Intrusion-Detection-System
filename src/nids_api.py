"""
╔══════════════════════════════════════════════════════════════╗
║          AI-NIDS  —  Start Command REST API                  ║
║          FastAPI  ·  v3.1.0  ·  MIT License                  ║
╚══════════════════════════════════════════════════════════════╝

Exposes every sub-operation of `./ai_nids.sh start` as a REST
endpoint so external orchestrators, CI pipelines, or dashboards
can drive the NIDS stack without shelling out.

Run:
    pip install fastapi "uvicorn[standard]" pydantic
    uvicorn nids_api:app --host 127.0.0.1 --port 27000 --reload

Swagger UI:  http://localhost:27000/docs
ReDoc:       http://localhost:27000/redoc
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import platform
import shutil
import signal
import subprocess
import time
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import BackgroundTasks, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

logging.basicConfig(level=os.getenv("NIDS_LOG_LEVEL", "INFO").upper(), format="%(message)s")
try:
    from .security_middleware import install_security
except ImportError:
    from security_middleware import install_security

HTTP_REQUESTS = Counter("nids_http_requests_total", "HTTP requests", ["method", "path", "status_code"])
HTTP_REQUEST_DURATION = Histogram("nids_http_request_duration_seconds", "API request duration", ["method", "path"])
ALERT_FEEDBACK_TOTAL = Counter("nids_alert_feedback_total", "Analyst alert feedback submitted", ["verdict"])

# ──────────────────────────────────────────────────────────────
# CONSTANTS  (mirror the variables at the top of ai_nids.sh)
# ──────────────────────────────────────────────────────────────
NIDS_DIR   = Path(os.getenv("NIDS_HOME", Path.home() / ".ai_nids"))
LOG_DIR    = Path(os.getenv("NIDS_LOG_DIR", NIDS_DIR / "logs"))
MODEL_DIR  = Path(os.getenv("NIDS_MODEL_DIR", NIDS_DIR / "models"))
CONFIG_DIR = NIDS_DIR / "config"
VENV_DIR   = NIDS_DIR / "venv"
KAFKA_DIR  = NIDS_DIR / "kafka"
ENV_FILE   = NIDS_DIR / ".env"
REPO_ROOT  = Path(__file__).resolve().parent.parent

# PID files written by ai_nids.sh start
PID_FILES: Dict[str, Path] = {
    "zookeeper":     NIDS_DIR / "zookeeper.pid",
    "kafka":         NIDS_DIR / "kafka.pid",
    "ml_engine":     NIDS_DIR / "ml_engine.pid",
    "elasticsearch": NIDS_DIR / "elasticsearch.pid",
}

KAFKA_TOPICS = ["nids.packets.raw", "nids.features", "nids.alerts"]

API_VERSION = "3.1.0"
API_TITLE   = "AI-NIDS Start API"


# ──────────────────────────────────────────────────────────────
# APP SETUP
# ──────────────────────────────────────────────────────────────
app = FastAPI(
    title=API_TITLE,
    description=(
        "REST API for the AI-Powered Network Intrusion Detection System.\n\n"
        "Wraps the `start` command of **ai_nids.sh** and exposes each sub-step "
        "(Zookeeper, Kafka, Suricata, Zeek, Elasticsearch, ML Engine) as an "
        "individual endpoint so you can start, stop, and monitor every component "
        "independently or all at once.\n\n"
        "All endpoints return structured JSON with `success`, `message`, `data`, "
        "and `timestamp` fields."
    ),
    version=API_VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_tags=[
        {"name": "stack",      "description": "Start / stop the full NIDS stack"},
        {"name": "components", "description": "Individual component control"},
        {"name": "status",     "description": "Health and status endpoints"},
        {"name": "alerts",     "description": "Live alert stream and statistics"},
        {"name": "config",     "description": "Read and validate configuration"},
    ],
)

# Authentication is fail-closed unless explicitly disabled for isolated local development.
install_security(app)

# Keep browser access local by default; never use "*" for an admin API.
_CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "NIDS_CORS_ORIGINS",
        "http://127.0.0.1:27000,http://localhost:27000",
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)


# ──────────────────────────────────────────────────────────────
# ENUMS
# ──────────────────────────────────────────────────────────────
class NIDSMode(str, Enum):
    ids = "ids"   # passive, alert-only
    ips = "ips"   # inline blocking via NFQUEUE


class ComponentName(str, Enum):
    zookeeper     = "zookeeper"
    kafka         = "kafka"
    suricata      = "suricata"
    zeek          = "zeek"
    elasticsearch = "elasticsearch"
    ml_engine     = "ml_engine"


class ProcessStatus(str, Enum):
    running   = "running"
    stopped   = "stopped"
    not_found = "not_found"   # binary not installed


class AlertSeverity(str, Enum):
    critical = "critical"
    high     = "high"
    medium   = "medium"
    low      = "low"


# ──────────────────────────────────────────────────────────────
# REQUEST / RESPONSE MODELS
# ──────────────────────────────────────────────────────────────
class StartRequest(BaseModel):
    interface: str = Field(
        default="eth0",
        description="Network interface to monitor (e.g. eth0, ens3, en0)",
        json_schema_extra={"example": "eth0"},
    )
    mode: NIDSMode = Field(
        default=NIDSMode.ids,
        description="ids = passive alert-only, ips = inline Netfilter blocking",
    )
    components: Optional[List[ComponentName]] = Field(
        default=None,
        description="Start only these components. Omit to start all.",
        json_schema_extra={"example": ["zookeeper", "kafka", "ml_engine"]},
    )
    wait_for_ready: bool = Field(
        default=True,
        description="Block until each service reports ready before continuing",
    )
    timeout_seconds: int = Field(
        default=30,
        ge=5,
        le=120,
        description="Max seconds to wait per service during startup",
    )


class StopRequest(BaseModel):
    components: Optional[List[ComponentName]] = Field(
        default=None,
        description="Stop only these components. Omit to stop all.",
    )
    force: bool = Field(
        default=False,
        description="Send SIGKILL instead of SIGTERM",
    )


class ComponentStartRequest(BaseModel):
    interface: str = Field(default="eth0", json_schema_extra={"example": "eth0"})
    mode: NIDSMode = Field(default=NIDSMode.ids)


class NIDSResponse(BaseModel):
    success:   bool
    message:   str
    data:      Optional[Any] = None
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class ComponentStatusOut(BaseModel):
    name:        ComponentName
    status:      ProcessStatus
    pid:         Optional[int]   = None
    installed:   bool
    binary_path: Optional[str]   = None
    uptime_seconds: Optional[float] = None


class StackStatusOut(BaseModel):
    overall:     str   # "healthy" | "degraded" | "stopped"
    components:  List[ComponentStatusOut]
    alert_count: int
    started_at:  Optional[str]
    interface:   Optional[str]
    mode:        Optional[str]


class URLConfig(BaseModel):
    api_host: str = Field(default="0.0.0.0", json_schema_extra={"example": "0.0.0.0"})
    api_port: int = Field(default=27000, ge=1, le=65535, json_schema_extra={"example": 27000})
    api_url: str = Field(default="http://localhost:27000", json_schema_extra={"example": "http://localhost:27000"})
    kafka_broker: str = Field(default="localhost:9092", json_schema_extra={"example": "localhost:9092"})
    kafka_url: str = Field(default="kafka://localhost:9092", json_schema_extra={"example": "kafka://localhost:9092"})
    es_host: str = Field(default="localhost", json_schema_extra={"example": "localhost"})
    es_port: int = Field(default=9200, ge=1, le=65535, json_schema_extra={"example": 9200})
    es_url: str = Field(default="http://localhost:9200", json_schema_extra={"example": "http://localhost:9200"})
    kibana_host: str = Field(default="localhost", json_schema_extra={"example": "localhost"})
    kibana_port: int = Field(default=5601, ge=1, le=65535, json_schema_extra={"example": 5601})
    kibana_url: str = Field(default="http://localhost:5601", json_schema_extra={"example": "http://localhost:5601"})


class AlertOut(BaseModel):
    timestamp:  str
    alert_id:   str
    type:       str
    severity:   AlertSeverity
    src_ip:     str
    dst_ip:     str
    dst_port:   int
    protocol:   str
    confidence: float
    model:      str
    action:     str


class StartupResultItem(BaseModel):
    component:   ComponentName
    success:     bool
    message:     str
    pid:         Optional[int] = None
    duration_ms: float


class StartResponse(BaseModel):
    success:   bool
    message:   str
    interface: str
    mode:      NIDSMode
    results:   List[StartupResultItem]
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


# ──────────────────────────────────────────────────────────────
# IN-MEMORY STATE
# ──────────────────────────────────────────────────────────────
_state: Dict[str, Any] = {
    "started_at": None,
    "interface":  None,
    "mode":       None,
}


# ──────────────────────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────────────────────
def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_sensitive_env_key(key: str) -> bool:
    """Identify environment variable names that should never be exposed by the API."""
    normalized = key.upper()
    return any(
        marker in normalized
        for marker in ("PASSWORD", "PASSWD", "SECRET", "TOKEN", "API_KEY", "ACCESS_KEY", "PRIVATE_KEY", "CREDENTIAL", "AUTH")
    )


def _read_pid(pid_file: Path) -> Optional[int]:
    """Return the PID from a .pid file, or None if absent/stale."""
    try:
        pid = int(pid_file.read_text().strip())
        os.kill(pid, 0)
        return pid
    except (FileNotFoundError, ValueError, ProcessLookupError, PermissionError):
        return None


def _component_status(name: ComponentName) -> ComponentStatusOut:
    """Build a ComponentStatusOut for one component."""
    pid: Optional[int] = None
    installed = False
    binary_path: Optional[str] = None
    proc_status = ProcessStatus.not_found

    if name in (ComponentName.zookeeper, ComponentName.kafka):
        key = name.value
        pid = _read_pid(PID_FILES[key])
        installed = (KAFKA_DIR / "bin").exists()
        proc_status = (
            ProcessStatus.running if pid
            else ProcessStatus.stopped if installed
            else ProcessStatus.not_found
        )

    elif name == ComponentName.ml_engine:
        pid = _read_pid(PID_FILES["ml_engine"])
        py = shutil.which("python3")
        installed = py is not None
        binary_path = py
        proc_status = (
            ProcessStatus.running if pid
            else ProcessStatus.stopped if installed
            else ProcessStatus.not_found
        )

    elif name == ComponentName.suricata:
        suri = shutil.which("suricata")
        installed = suri is not None
        binary_path = suri
        proc_status = ProcessStatus.stopped if installed else ProcessStatus.not_found

    elif name == ComponentName.zeek:
        zeek = shutil.which("zeek") or shutil.which("bro")
        installed = zeek is not None
        binary_path = zeek
        proc_status = ProcessStatus.stopped if installed else ProcessStatus.not_found

    elif name == ComponentName.elasticsearch:
        pid = _read_pid(PID_FILES["elasticsearch"])
        es = shutil.which("elasticsearch")
        installed = es is not None
        binary_path = es
        proc_status = (
            ProcessStatus.running if pid
            else ProcessStatus.stopped if installed
            else ProcessStatus.not_found
        )

    return ComponentStatusOut(
        name=name,
        status=proc_status,
        pid=pid,
        installed=installed,
        binary_path=binary_path,
        uptime_seconds=None,
    )


def _count_alerts() -> int:
    alert_log = LOG_DIR / "ml_alerts.jsonl"
    if not alert_log.exists():
        return 0
    try:
        return sum(1 for _ in alert_log.open())
    except OSError:
        return 0


def _read_alerts(
    limit: int = 50,
    severity: Optional[AlertSeverity] = None,
    attack_type: Optional[str] = None,
) -> List[AlertOut]:
    alert_log = LOG_DIR / "ml_alerts.jsonl"
    if not alert_log.exists():
        return []
    results: List[AlertOut] = []
    lines = alert_log.read_text().splitlines()
    for line in reversed(lines):
        if len(results) >= limit:
            break
        try:
            obj = json.loads(line)
            if severity and obj.get("severity") != severity.value:
                continue
            if attack_type and attack_type.lower() not in obj.get("type", "").lower():
                continue
            results.append(AlertOut(**obj))
        except Exception:
            continue
    return results


async def _run_proc(cmd: List[str], log_file: Path) -> tuple:
    """Launch a subprocess, redirect to log_file. Returns (success, message)."""
    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        with log_file.open("a") as lf:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=lf, stderr=lf,
            )
        await asyncio.sleep(1.5)
        if proc.returncode is not None and proc.returncode != 0:
            return False, f"Exited with code {proc.returncode}"
        return True, str(proc.pid)
    except FileNotFoundError:
        return False, f"Binary not found: {cmd[0]}"
    except Exception as exc:
        return False, str(exc)


# ──────────────────────────────────────────────────────────────
# STARTUP FUNCTIONS  (mirror each block in cmd_start)
# ──────────────────────────────────────────────────────────────
async def _start_zookeeper(iface: str, mode: str, timeout: int) -> StartupResultItem:
    t0 = time.monotonic()
    zoo_sh  = KAFKA_DIR / "bin" / "zookeeper-server-start.sh"
    zoo_cfg = KAFKA_DIR / "config" / "zookeeper.properties"

    if not zoo_sh.exists():
        return StartupResultItem(
            component=ComponentName.zookeeper, success=False, pid=None,
            message="Kafka not found at ~/.ai_nids/kafka/. Run: ./ai_nids.sh install",
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
        )

    ok, msg = await _run_proc([str(zoo_sh), str(zoo_cfg)], LOG_DIR / "zookeeper.log")
    pid = None
    if ok:
        await asyncio.sleep(2)
        try:
            pid = int(msg)
            PID_FILES["zookeeper"].write_text(str(pid))
        except ValueError:
            pass

    return StartupResultItem(
        component=ComponentName.zookeeper,
        success=ok, pid=pid,
        message=f"Zookeeper started (PID {pid})" if ok else f"Zookeeper failed: {msg}",
        duration_ms=round((time.monotonic() - t0) * 1000, 1),
    )


async def _start_kafka(iface: str, mode: str, timeout: int) -> StartupResultItem:
    t0 = time.monotonic()
    kafka_sh  = KAFKA_DIR / "bin" / "kafka-server-start.sh"
    kafka_cfg = KAFKA_DIR / "config" / "server.properties"
    topics_sh = KAFKA_DIR / "bin" / "kafka-topics.sh"

    if not kafka_sh.exists():
        return StartupResultItem(
            component=ComponentName.kafka, success=False,
            message="Kafka not found. Run: ./ai_nids.sh install",
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
        )

    await asyncio.sleep(3)  # Let Zookeeper bind first

    ok, msg = await _run_proc([str(kafka_sh), str(kafka_cfg)], LOG_DIR / "kafka.log")
    pid = None
    if ok:
        await asyncio.sleep(3)
        try:
            pid = int(msg)
            PID_FILES["kafka"].write_text(str(pid))
        except ValueError:
            pass

        # Create required Kafka topics
        for topic in KAFKA_TOPICS:
            try:
                await asyncio.create_subprocess_exec(
                    str(topics_sh),
                    "--create", "--if-not-exists",
                    "--bootstrap-server", "localhost:9092",
                    "--topic", topic,
                    "--partitions", "3",
                    "--replication-factor", "1",
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
            except Exception:
                pass

    return StartupResultItem(
        component=ComponentName.kafka,
        success=ok, pid=pid,
        message=(
            f"Kafka started (PID {pid}); topics: {', '.join(KAFKA_TOPICS)}"
            if ok else f"Kafka failed: {msg}"
        ),
        duration_ms=round((time.monotonic() - t0) * 1000, 1),
    )


async def _start_suricata(iface: str, mode: str, timeout: int) -> StartupResultItem:
    t0 = time.monotonic()
    suri_bin = shutil.which("suricata")
    cfg      = CONFIG_DIR / "suricata.yaml"

    if not suri_bin:
        return StartupResultItem(
            component=ComponentName.suricata, success=False,
            message="Suricata not installed. Run: ./ai_nids.sh install",
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
        )
    if not cfg.exists():
        return StartupResultItem(
            component=ComponentName.suricata, success=False,
            message=f"Config missing: {cfg}. Run: ./ai_nids.sh setup",
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
        )

    cmd = [suri_bin, "-c", str(cfg), "-i", iface,
           "--pidfile", str(NIDS_DIR / "suricata.pid")]
    if mode == "ips":
        cmd += ["-q", "0"]   # NFQUEUE for inline blocking

    ok, msg = await _run_proc(cmd, LOG_DIR / "suricata.log")
    return StartupResultItem(
        component=ComponentName.suricata,
        success=ok, pid=None,
        message=f"Suricata listening on {iface} (mode={mode})" if ok else f"Suricata failed: {msg}",
        duration_ms=round((time.monotonic() - t0) * 1000, 1),
    )


async def _start_zeek(iface: str, mode: str, timeout: int) -> StartupResultItem:
    t0 = time.monotonic()
    zeekctl = shutil.which("zeekctl")
    zeek    = shutil.which("zeek") or shutil.which("bro")

    if not zeekctl and not zeek:
        return StartupResultItem(
            component=ComponentName.zeek, success=False,
            message="Zeek not installed. Run: ./ai_nids.sh install",
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
        )

    if zeekctl:
        ok, msg = await _run_proc(["zeekctl", "deploy"], LOG_DIR / "zeek.log")
    else:
        ok, msg = await _run_proc([str(zeek), "-i", iface], LOG_DIR / "zeek.log")

    return StartupResultItem(
        component=ComponentName.zeek,
        success=ok, pid=None,
        message="Zeek flow analyzer started" if ok else f"Zeek failed: {msg}",
        duration_ms=round((time.monotonic() - t0) * 1000, 1),
    )


async def _start_elasticsearch(iface: str, mode: str, timeout: int) -> StartupResultItem:
    t0 = time.monotonic()
    es_bin = shutil.which("elasticsearch")

    if not es_bin:
        return StartupResultItem(
            component=ComponentName.elasticsearch, success=False,
            message="Elasticsearch not installed. Run: ./ai_nids.sh install",
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
        )

    sysd = shutil.which("systemctl")
    if sysd:
        ok, msg = await _run_proc([sysd, "start", "elasticsearch"],
                                  LOG_DIR / "elasticsearch.log")
    else:
        pid_path = str(NIDS_DIR / "elasticsearch.pid")
        ok, msg  = await _run_proc([es_bin, "-d", "-p", pid_path],
                                   LOG_DIR / "elasticsearch.log")

    return StartupResultItem(
        component=ComponentName.elasticsearch,
        success=ok, pid=None,
        message="Elasticsearch started on port 9200" if ok else f"Elasticsearch failed: {msg}",
        duration_ms=round((time.monotonic() - t0) * 1000, 1),
    )


async def _start_ml_engine(iface: str, mode: str, timeout: int) -> StartupResultItem:
    """Launch the real Suricata/Zeek event-to-model inference worker."""
    t0 = time.monotonic()
    python_bin = str(VENV_DIR / "bin" / "python3")
    if not Path(python_bin).exists():
        python_bin = shutil.which("python3") or "python3"
    pipeline = REPO_ROOT / "src" / "nids_pipeline.py"
    if not pipeline.exists():
        return StartupResultItem(
            component=ComponentName.ml_engine, success=False, pid=None,
            message=f"Inference pipeline missing: {pipeline}",
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
        )
    cmd = [python_bin, str(pipeline), "--suricata-eve",
           os.getenv("NIDS_SURICATA_EVE", "/var/log/suricata/eve.json")]
    zeek_log = os.getenv("NIDS_ZEEK_CONN_LOG")
    if zeek_log:
        cmd += ["--zeek-conn", zeek_log]
    if os.getenv("NIDS_CAPTURE_INTERFACE"):
        cmd += ["--interface", os.getenv("NIDS_CAPTURE_INTERFACE", iface)]
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        log_fh = (LOG_DIR / "ml_engine.log").open("a")
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=log_fh, stderr=log_fh,
            env={**os.environ, "NIDS_LOG_DIR": str(LOG_DIR), "NIDS_MODEL_DIR": str(MODEL_DIR)},
        )
        await asyncio.sleep(1.0)
        if proc.returncode is not None and proc.returncode != 0:
            return StartupResultItem(
                component=ComponentName.ml_engine, success=False, pid=None,
                message="Inference worker exited. Check model artifacts and ml_engine.log.",
                duration_ms=round((time.monotonic() - t0) * 1000, 1),
            )
        PID_FILES["ml_engine"].write_text(str(proc.pid))
        return StartupResultItem(
            component=ComponentName.ml_engine, success=True, pid=proc.pid,
            message="Event-to-feature-to-model inference worker started",
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
        )
    except Exception as exc:
        return StartupResultItem(
            component=ComponentName.ml_engine, success=False, pid=None,
            message=f"ML engine start failed: {exc}",
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
        )


# Component → async start function map
_STARTERS = {
    ComponentName.zookeeper:     _start_zookeeper,
    ComponentName.kafka:         _start_kafka,
    ComponentName.suricata:      _start_suricata,
    ComponentName.zeek:          _start_zeek,
    ComponentName.elasticsearch: _start_elasticsearch,
    ComponentName.ml_engine:     _start_ml_engine,
}

# Dependency-ordered startup sequence (mirrors ai_nids.sh cmd_start)
_START_ORDER = [
    ComponentName.zookeeper,
    ComponentName.kafka,
    ComponentName.elasticsearch,
    ComponentName.suricata,
    ComponentName.zeek,
    ComponentName.ml_engine,
]


# ══════════════════════════════════════════════════════════════
# ROUTES — STACK
# ══════════════════════════════════════════════════════════════
@app.post(
    "/start",
    response_model=StartResponse,
    status_code=status.HTTP_200_OK,
    tags=["stack"],
    summary="Start the full NIDS stack",
    description=(
        "Mirrors `./ai_nids.sh start`. Launches components in dependency order: "
        "Zookeeper → Kafka → Elasticsearch → Suricata → Zeek → ML Engine. "
        "Use `components` to start a subset only. Returns per-component results with PID and timing."
    ),
)
async def start_stack(req: StartRequest):
    targets = req.components if req.components else _START_ORDER
    # Enforce dependency order even for subsets
    ordered = [c for c in _START_ORDER if c in targets]

    results: List[StartupResultItem] = []
    for component in ordered:
        item = await _STARTERS[component](req.interface, req.mode.value, req.timeout_seconds)
        results.append(item)

    any_ok = any(r.success for r in results)
    all_ok = all(r.success for r in results)

    if any_ok:
        _state["started_at"] = _utcnow()
        _state["interface"]  = req.interface
        _state["mode"]       = req.mode.value

    return StartResponse(
        success=all_ok,
        message=(
            "All components started successfully"
            if all_ok else
            "Stack partially started — check results for details"
        ),
        interface=req.interface,
        mode=req.mode,
        results=results,
    )


@app.post(
    "/stop",
    response_model=NIDSResponse,
    tags=["stack"],
    summary="Stop the full NIDS stack",
    description=(
        "Sends SIGTERM (or SIGKILL if force=true) to all PID-tracked processes. "
        "Also calls `zeekctl stop` and `systemctl stop elasticsearch` where available."
    ),
)
async def stop_stack(req: StopRequest = StopRequest()):
    targets = req.components if req.components else list(ComponentName)
    sig = signal.SIGKILL if req.force else signal.SIGTERM
    stopped, failed = [], []

    for comp in targets:
        pid_file = PID_FILES.get(comp.value)
        if pid_file:
            pid = _read_pid(pid_file)
            if pid:
                try:
                    os.kill(pid, sig)
                    pid_file.unlink(missing_ok=True)
                    stopped.append(comp.value)
                except ProcessLookupError:
                    pid_file.unlink(missing_ok=True)
                    stopped.append(f"{comp.value} (already stopped)")
                except PermissionError:
                    failed.append(f"{comp.value} (permission denied)")

    if ComponentName.zeek in targets:
        try:
            subprocess.run(["zeekctl", "stop"], timeout=10,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stopped.append("zeek (zeekctl)")
        except Exception:
            pass

    if ComponentName.elasticsearch in targets:
        try:
            subprocess.run(["systemctl", "stop", "elasticsearch"], timeout=15,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stopped.append("elasticsearch (systemctl)")
        except Exception:
            pass

    _state["started_at"] = None
    return NIDSResponse(
        success=len(failed) == 0,
        message=f"Stopped: {stopped}" + (f" | Failed: {failed}" if failed else ""),
        data={"stopped": stopped, "failed": failed},
    )


# ══════════════════════════════════════════════════════════════
# ROUTES — INDIVIDUAL COMPONENTS
# ══════════════════════════════════════════════════════════════
@app.post(
    "/start/zookeeper",
    response_model=StartupResultItem,
    tags=["components"],
    summary="Start Zookeeper only",
    description=(
        "Starts ~/.ai_nids/kafka/bin/zookeeper-server-start.sh. "
        "Must be called before /start/kafka."
    ),
)
async def start_zookeeper(req: ComponentStartRequest = ComponentStartRequest()):
    return await _start_zookeeper(req.interface, req.mode.value, 30)


@app.post(
    "/start/kafka",
    response_model=StartupResultItem,
    tags=["components"],
    summary="Start Kafka broker only",
    description=(
        "Starts the Kafka broker and creates topics: "
        "nids.packets.raw, nids.features, nids.alerts (3 partitions each). "
        "Zookeeper must already be running."
    ),
)
async def start_kafka(req: ComponentStartRequest = ComponentStartRequest()):
    return await _start_kafka(req.interface, req.mode.value, 30)


@app.post(
    "/start/suricata",
    response_model=StartupResultItem,
    tags=["components"],
    summary="Start Suricata IDS/IPS",
    description=(
        "Starts Suricata using ~/.ai_nids/config/suricata.yaml on the given interface. "
        "IPS mode adds `-q 0` for NFQUEUE inline blocking. "
        "Requires root / CAP_NET_RAW for packet capture."
    ),
)
async def start_suricata(req: ComponentStartRequest = ComponentStartRequest()):
    return await _start_suricata(req.interface, req.mode.value, 30)


@app.post(
    "/start/zeek",
    response_model=StartupResultItem,
    tags=["components"],
    summary="Start Zeek network analyzer",
    description=(
        "Runs `zeekctl deploy` if available, otherwise `zeek -i <interface>`. "
        "Generates structured conn/http/dns/ssl logs used as ML feature input."
    ),
)
async def start_zeek(req: ComponentStartRequest = ComponentStartRequest()):
    return await _start_zeek(req.interface, req.mode.value, 30)


@app.post(
    "/start/elasticsearch",
    response_model=StartupResultItem,
    tags=["components"],
    summary="Start Elasticsearch",
    description="Starts Elasticsearch via systemctl or direct binary. Serves as the alert and flow log store.",
)
async def start_elasticsearch(req: ComponentStartRequest = ComponentStartRequest()):
    return await _start_elasticsearch(req.interface, req.mode.value, 30)


@app.post(
    "/start/ml-engine",
    response_model=StartupResultItem,
    tags=["components"],
    summary="Start the ML inference engine",
    description=(
        "Launches ml_engine_runner.py as a background process. "
        "Classifies network flows using Random Forest + Autoencoder and "
        "appends JSON alerts to ~/.ai_nids/logs/ml_alerts.jsonl."
    ),
)
async def start_ml_engine(req: ComponentStartRequest = ComponentStartRequest()):
    return await _start_ml_engine(req.interface, req.mode.value, 30)


@app.post(
    "/stop/{component}",
    response_model=NIDSResponse,
    tags=["components"],
    summary="Stop a single component",
    description="Stops the named component by PID or system command.",
)
async def stop_component(
    component: ComponentName,
    force: bool = Query(default=False, description="Use SIGKILL instead of SIGTERM"),
):
    return await stop_stack(StopRequest(components=[component], force=force))


# ══════════════════════════════════════════════════════════════
# ROUTES — STATUS
# ══════════════════════════════════════════════════════════════
@app.get(
    "/status",
    response_model=StackStatusOut,
    tags=["status"],
    summary="Full stack status",
    description=(
        "Returns run/stop/not-found status for every component, "
        "total alert count, and stack metadata (interface, mode, started_at)."
    ),
)
async def stack_status():
    components = [_component_status(c) for c in ComponentName]
    running_count = sum(1 for c in components if c.status == ProcessStatus.running)
    overall = (
        "healthy"  if running_count >= 3 else
        "degraded" if running_count >= 1 else
        "stopped"
    )
    return StackStatusOut(
        overall=overall,
        components=components,
        alert_count=_count_alerts(),
        started_at=_state.get("started_at"),
        interface=_state.get("interface"),
        mode=_state.get("mode"),
    )


@app.get(
    "/status/{component}",
    response_model=ComponentStatusOut,
    tags=["status"],
    summary="Single component status",
    description="Returns PID, installed flag, binary path, and status for the named component.",
)
async def component_status(component: ComponentName):
    return _component_status(component)


@app.get(
    "/health",
    tags=["status"],
    summary="Lightweight liveness probe",
    description="Returns 200 OK immediately. Use for k8s liveness / load-balancer health checks.",
)
async def health():
    return {"status": "ok", "version": API_VERSION, "timestamp": _utcnow()}


# ══════════════════════════════════════════════════════════════
# ROUTES — ALERTS
# ══════════════════════════════════════════════════════════════
@app.get(
    "/alerts",
    response_model=List[AlertOut],
    tags=["alerts"],
    summary="Fetch recent alerts",
    description=(
        "Reads ml_alerts.jsonl newest-first. "
        "Filter by severity (critical/high/medium/low) or attack_type substring."
    ),
)
async def get_alerts(
    limit: int = Query(default=50, ge=1, le=500),
    severity: Optional[AlertSeverity] = Query(default=None),
    attack_type: Optional[str] = Query(default=None, description="Substring match on attack type"),
):
    return _read_alerts(limit=limit, severity=severity, attack_type=attack_type)


@app.get(
    "/alerts/stats",
    response_model=NIDSResponse,
    tags=["alerts"],
    summary="Alert statistics",
    description="Total count, breakdown by severity, top 5 attack types, block vs log ratio.",
)
async def alert_stats():
    alert_log = LOG_DIR / "ml_alerts.jsonl"
    if not alert_log.exists():
        return NIDSResponse(
            success=True, message="No alerts yet",
            data={"total": 0, "by_severity": {}, "top_types": [], "actions": {}},
        )

    by_sev: Dict[str, int]  = {}
    by_type: Dict[str, int] = {}
    by_act: Dict[str, int]  = {}

    for line in alert_log.read_text().splitlines():
        try:
            obj = json.loads(line)
            sev   = obj.get("severity", "unknown")
            atype = obj.get("type",     "unknown")
            act   = obj.get("action",   "unknown")
            by_sev[sev]    = by_sev.get(sev, 0) + 1
            by_type[atype] = by_type.get(atype, 0) + 1
            by_act[act]    = by_act.get(act, 0) + 1
        except Exception:
            continue

    total = sum(by_sev.values())
    top5  = sorted(by_type.items(), key=lambda x: x[1], reverse=True)[:5]

    return NIDSResponse(
        success=True,
        message=f"Statistics across {total} alerts",
        data={
            "total":       total,
            "by_severity": by_sev,
            "top_types":   [{"type": t, "count": c} for t, c in top5],
            "actions":     by_act,
        },
    )


@app.get(
    "/alerts/stream",
    tags=["alerts"],
    summary="Server-Sent Events live alert stream",
    description=(
        "Streams new lines from ml_alerts.jsonl as SSE events. "
        "Connect with: `curl -N http://localhost:27000/alerts/stream`"
    ),
)
async def alert_stream():
    alert_log = LOG_DIR / "ml_alerts.jsonl"

    async def generator():
        last_pos = alert_log.stat().st_size if alert_log.exists() else 0
        while True:
            await asyncio.sleep(1)
            if not alert_log.exists():
                continue
            size = alert_log.stat().st_size
            if size > last_pos:
                with alert_log.open() as f:
                    f.seek(last_pos)
                    for line in f:
                        line = line.strip()
                        if line:
                            yield f"data: {line}\n\n"
                last_pos = size

    return StreamingResponse(
        generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ══════════════════════════════════════════════════════════════
# ROUTES — CONFIG
# ══════════════════════════════════════════════════════════════
@app.get(
    "/config",
    response_model=NIDSResponse,
    tags=["config"],
    summary="Read all configuration files",
    description="Returns suricata.yaml, zeek_node.cfg, ml_config.yaml, .env, and path constants as JSON.",
)
async def get_config():
    def safe_read(p: Path) -> str:
        try:
            return p.read_text()
        except FileNotFoundError:
            return f"[not found: {p}]"

    return NIDSResponse(
        success=True,
        message="Configuration loaded",
        data={
            "suricata_yaml":  safe_read(CONFIG_DIR / "suricata.yaml"),
            "zeek_node_cfg":  safe_read(CONFIG_DIR / "zeek_node.cfg"),
            "ml_config_yaml": safe_read(CONFIG_DIR / "ml_config.yaml"),
            "env":            "[redacted; use /config/env for filtered values]",
            "paths": {
                "nids_dir":   str(NIDS_DIR),
                "log_dir":    str(LOG_DIR),
                "model_dir":  str(MODEL_DIR),
                "config_dir": str(CONFIG_DIR),
                "venv_dir":   str(VENV_DIR),
                "kafka_dir":  str(KAFKA_DIR),
            },
        },
    )


@app.get(
    "/config/env",
    response_model=NIDSResponse,
    tags=["config"],
    summary="Read .env file",
    description="Returns the key=value pairs from ~/.ai_nids/.env as a dictionary.",
)
async def get_env():
    if not ENV_FILE.exists():
        raise HTTPException(
            status_code=404,
            detail=f".env not found at {ENV_FILE}. Run: ./ai_nids.sh setup",
        )
    env_vars: Dict[str, str] = {}
    for line in ENV_FILE.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, val = line.partition("=")
            env_key = key.strip()
            env_vars[env_key] = "***REDACTED***" if _is_sensitive_env_key(env_key) else val.strip()
    return NIDSResponse(success=True, message="Environment variables", data=env_vars)


def _read_url_config() -> URLConfig:
    defaults = URLConfig().model_dump()
    if not ENV_FILE.exists():
        return URLConfig(**defaults)
    stored: Dict[str, str] = {}
    for line in ENV_FILE.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, val = line.partition("=")
            stored[key.strip()] = val.strip()
    data = {**defaults}
    mapping = {
        "NIDS_API_HOST": "api_host",
        "NIDS_API_PORT": "api_port",
        "NIDS_API_URL": "api_url",
        "KAFKA_BROKER": "kafka_broker",
        "KAFKA_URL": "kafka_url",
        "ES_HOST": "es_host",
        "ES_PORT": "es_port",
        "ES_URL": "es_url",
        "KIBANA_HOST": "kibana_host",
        "KIBANA_PORT": "kibana_port",
        "KIBANA_URL": "kibana_url",
    }
    for env_key, model_key in mapping.items():
        if env_key in stored:
            val = stored[env_key]
            if model_key.endswith("_port"):
                try:
                    data[model_key] = int(val)
                except ValueError:
                    pass
            else:
                data[model_key] = val
    return URLConfig(**data)


def _write_url_config(cfg: URLConfig) -> None:
    existing: Dict[str, str] = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, _, val = line.partition("=")
                existing[key.strip()] = val.strip()

    mapping = {
        "NIDS_API_HOST": cfg.api_host,
        "NIDS_API_PORT": str(cfg.api_port),
        "NIDS_API_URL": cfg.api_url,
        "KAFKA_BROKER": cfg.kafka_broker,
        "KAFKA_URL": cfg.kafka_url,
        "ES_HOST": cfg.es_host,
        "ES_PORT": str(cfg.es_port),
        "ES_URL": cfg.es_url,
        "KIBANA_HOST": cfg.kibana_host,
        "KIBANA_PORT": str(cfg.kibana_port),
        "KIBANA_URL": cfg.kibana_url,
    }
    existing.update(mapping)
    lines = []
    for k, v in existing.items():
        lines.append(f"{k}={v}")
    ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
    ENV_FILE.write_text("\n".join(lines) + "\n")


@app.get(
    "/config/urls",
    response_model=NIDSResponse,
    tags=["config"],
    summary="Get URL and IP configuration",
    description="Returns API, Kafka, Elasticsearch, and Kibana URLs/IPs from ~/.ai_nids/.env.",
)
async def get_url_config():
    cfg = _read_url_config()
    return NIDSResponse(
        success=True,
        message="URL and IP configuration",
        data=cfg.model_dump(),
    )


@app.post(
    "/config/urls",
    response_model=NIDSResponse,
    tags=["config"],
    summary="Update URL and IP configuration",
    description="Persists new API, Kafka, Elasticsearch, and Kibana URLs/IPs to ~/.ai_nids/.env.",
)
async def update_url_config(cfg: URLConfig):
    _write_url_config(cfg)
    return NIDSResponse(
        success=True,
        message="URL and IP configuration saved",
        data=cfg.model_dump(),
    )


@app.get(
    "/config/validate",
    response_model=NIDSResponse,
    tags=["config"],
    summary="Validate configuration and dependencies",
    description=(
        "Checks that all required config files exist, ML models are trained, "
        "and system binaries are installed."
    ),
)
async def validate_config():
    checks: Dict[str, Any] = {}

    # Required config files
    for name, path in {
        "suricata.yaml":  CONFIG_DIR / "suricata.yaml",
        "zeek_node.cfg":  CONFIG_DIR / "zeek_node.cfg",
        "ml_config.yaml": CONFIG_DIR / "ml_config.yaml",
        ".env":           ENV_FILE,
    }.items():
        checks[name] = {"exists": path.exists(), "path": str(path)}

    # ML model files
    checks["models"] = {
        m: {"exists": (MODEL_DIR / m).exists()}
        for m in ["rf_model.pkl", "scaler.pkl", "isolation_forest.pkl"]
    }

    # System binaries
    for binary in ["suricata", "zeek", "elasticsearch", "python3", "java"]:
        p = shutil.which(binary)
        checks[f"binary_{binary}"] = {"installed": p is not None, "path": p}

    # Kafka
    checks["kafka_dir"] = {"exists": KAFKA_DIR.exists(), "path": str(KAFKA_DIR)}

    # Python venv
    checks["venv"] = {
        "exists": (VENV_DIR / "bin" / "python3").exists(),
        "path":   str(VENV_DIR),
    }

    all_good = all(
        v.get("exists", v.get("installed", True))
        for k, v in checks.items()
        if isinstance(v, dict) and k != "models"
    )

    return NIDSResponse(
        success=all_good,
        message=(
            "All checks passed"
            if all_good else
            "Some checks failed — run ./ai_nids.sh install or ./ai_nids.sh setup"
        ),
        data=checks,
    )


# ══════════════════════════════════════════════════════════════
# GUI DASHBOARD
# ══════════════════════════════════════════════════════════════
GUI_DIR = REPO_ROOT / "scripts"

@app.get("/gui", tags=["status"], summary="Open GUI dashboard", include_in_schema=False)
async def gui_dashboard():
    idx = GUI_DIR / "nids_gui_dashboard.html"
    if not idx.exists():
        raise HTTPException(status_code=404, detail="GUI dashboard not found")
    return FileResponse(str(idx))


# ══════════════════════════════════════════════════════════════
# ROOT
# ══════════════════════════════════════════════════════════════
@app.get("/", tags=["status"], summary="API overview")
async def root():
    return {
        "name":    API_TITLE,
        "version": API_VERSION,
        "docs":    "/docs",
        "redoc":   "/redoc",
        "endpoints": {
            "POST /start":                 "Start full NIDS stack (all components)",
            "POST /stop":                  "Stop full NIDS stack",
            "POST /start/zookeeper":       "Start Zookeeper only",
            "POST /start/kafka":           "Start Kafka broker + create topics",
            "POST /start/suricata":        "Start Suricata IDS/IPS",
            "POST /start/zeek":            "Start Zeek network analyzer",
            "POST /start/elasticsearch":   "Start Elasticsearch",
            "POST /start/ml-engine":       "Start ML inference engine",
            "POST /stop/{component}":      "Stop a single component",
            "GET  /status":                "Full stack status + alert count",
            "GET  /status/{component}":    "Single component status",
            "GET  /health":                "Liveness probe (k8s ready)",
            "GET  /alerts":                "Recent alerts (filterable)",
            "GET  /alerts/stats":          "Alert statistics by severity / type",
            "GET  /alerts/stream":         "Server-Sent Events live stream",
            "GET  /config":                "All config files as JSON",
            "GET  /config/env":            ".env variables as dict",
            "GET  /config/urls":           "URL and IP configuration",
            "POST /config/urls":           "Update URL and IP configuration",
            "GET  /config/validate":       "Validate config + binary dependencies",
            "GET  /gui":                   "Open web GUI dashboard",
        },
        "timestamp": _utcnow(),
    }


# ──────────────────────────────────────────────────────────────
# ENTRY POINT
# ──────────────────────────────────────────────────────────────
@app.middleware("http")
async def request_metrics(request, call_next):
    response = await call_next(request)
    route_path = getattr(request.scope.get("route"), "path", request.url.path)
    if route_path.startswith("/alerts/") and route_path.endswith("/feedback"):
        route_path = "/alerts/{alert_id}/feedback"
    elif route_path.startswith("/status/"):
        route_path = "/status/{component}"
    elif route_path.startswith("/stop/"):
        route_path = "/stop/{component}"
    HTTP_REQUESTS.labels(request.method, route_path, str(response.status_code)).inc()
    HTTP_REQUEST_DURATION.labels(request.method, route_path).observe(time.perf_counter() - started)
    logging.getLogger("nids.api").info(json.dumps({"event": "http_request", "method": request.method, "path": route_path, "status_code": response.status_code, "timestamp": _utcnow()}))
    return response


@app.get("/metrics", include_in_schema=False)
async def metrics():
    return PlainTextResponse(generate_latest().decode("utf-8"), media_type=CONTENT_TYPE_LATEST)


try:
    from .nids_evaluation import read_evaluation_summary, record_feedback
except ImportError:
    from nids_evaluation import read_evaluation_summary, record_feedback


class AlertFeedbackRequest(BaseModel):
    verdict: str = Field(description="false_positive, true_positive, benign, or malicious")
    notes: str = Field(default="", max_length=2000)


@app.post("/alerts/{alert_id}/feedback", response_model=NIDSResponse, tags=["alerts"])
async def submit_alert_feedback(alert_id: str, req: AlertFeedbackRequest):
    try:
        record_feedback(alert_id, req.verdict, notes=req.notes)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    ALERT_FEEDBACK_TOTAL.labels(req.verdict).inc()
    return NIDSResponse(success=True, message="Alert feedback recorded", data={"alert_id": alert_id, "verdict": req.verdict})


@app.get("/evaluation", tags=["alerts"])
async def evaluation_summary():
    return read_evaluation_summary(LOG_DIR)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        app,
        host=os.getenv("NIDS_API_HOST", "127.0.0.1"),
        port=int(os.getenv("NIDS_API_PORT", "27000")),
        reload=True,
        log_level="info",
    )
