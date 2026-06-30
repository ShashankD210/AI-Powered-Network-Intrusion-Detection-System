#!/usr/bin/env python3
"""
AI-NIDS CLI Terminal Dashboard
Interactive menu for monitoring, configuring, and controlling the NIDS stack.
Requires: rich (included in project dependencies)
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.prompt import Prompt, Confirm
    # removed - was causing render errors
    from rich.align import Align
    from rich.text import Text
except ImportError:
    print("Error: 'rich' library is required. Install it with: pip install rich")
    sys.exit(1)

REPO_ROOT = Path(__file__).resolve().parent.parent
NIDS_DIR = Path.home() / ".ai_nids"
ENV_FILE = NIDS_DIR / ".env"
LOG_DIR = NIDS_DIR / "logs"
CONFIG_DIR = NIDS_DIR / "config"
MODEL_DIR = NIDS_DIR / "models"
API_URL = "http://127.0.0.1:27000"
STANDALONE_URL = "http://127.0.0.1:27000"

console = Console()


def clear():
    os.system("cls" if os.name == "nt" else "clear")


def run(cmd, capture=False, cwd=REPO_ROOT):
    try:
        if capture:
            result = subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True, timeout=30)
            return result.stdout.strip(), result.returncode
        else:
            subprocess.run(cmd, shell=True, cwd=cwd, timeout=30)
            return "", 0
    except subprocess.TimeoutExpired:
        return "Command timed out", 1
    except Exception as e:
        return str(e), 1


def get_env():
    env = {"interface": "eth0", "mode": "ids", "kafka_broker": "localhost:9092", "es_host": "localhost", "es_port": "9200"}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, _, val = line.partition("=")
                env[key.strip().lower()] = val.strip()
    return env


def save_env(env):
    lines = []
    for k, v in env.items():
        lines.append(f"{k.upper()}={v}")
    ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
    ENV_FILE.write_text("\n".join(lines) + "\n")


def mock_status():
    """Generate mock status data for standalone mode."""
    return {
        "overall": "healthy",
        "components": [
            {"name": "api", "status": "running", "pid": 27000, "binary_path": "python3"},
            {"name": "gui", "status": "running", "pid": 27000, "binary_path": "python3"},
        ],
        "alert_count": 100,
        "interface": "eth0",
        "mode": "ids",
    }


def api_get(path):
    try:
        import urllib.request
        with urllib.request.urlopen(f"{API_URL}{path}", timeout=3) as resp:
            return json.loads(resp.read().decode()), 200
    except Exception as e:
        return {"error": str(e)}, 0


def show_banner():
    banner = """
[bold cyan]╔══════════════════════════════════════════════════════════════╗[/bold cyan]
[bold cyan]║[/bold cyan]  [bold white]AI-NIDS CLI Terminal Dashboard[/bold white]                      [bold cyan]║[/bold cyan]
[bold cyan]║[/bold cyan]  [bold white]Version 3.1  |  REST API on :27000[/bold white]                  [bold cyan]║[/bold cyan]
[bold cyan]╚══════════════════════════════════════════════════════════════╝[/bold cyan]"""
    console.print(Panel(Align.center(Text.from_markup(banner)), border_style="cyan", padding=(0, 2)))


def show_status():
    clear()
    show_banner()
    console.print("\n[bold]Fetching status...[/bold]\n")

    data, code = api_get("/status")
    if code != 200:
        console.print(f"[red]API unreachable ({data.get('error', 'unknown')})[/red]")
        Prompt.ask("Press Enter to continue")
        return

    table = Table(title="Component Status", show_header=True, header_style="bold magenta")
    table.add_column("Component", style="cyan")
    table.add_column("Status", justify="center")
    table.add_column("PID", justify="right")
    table.add_column("Binary", style="dim")

    for c in data.get("components", []):
        status = c.get("status", "unknown")
        color = "green" if status == "running" else ("red" if status == "stopped" else "yellow")
        table.add_row(
            c.get("name", ""),
            f"[{color}]{status}[/{color}]",
            str(c.get("pid") or "-"),
            c.get("binary_path", "-") or "-",
        )

    console.print(table)
    console.print(f"\n[bold]Overall:[/bold] {data.get('overall', 'unknown')}")
    console.print(f"[bold]Alerts:[/bold] {data.get('alert_count', 0)}")
    console.print(f"[bold]Interface:[/bold] {data.get('interface') or '-'}")
    console.print(f"[bold]Mode:[/bold] {data.get('mode') or '-'}")
    Prompt.ask("\nPress Enter to continue")


def show_alerts():
    clear()
    show_banner()
    console.print("\n[bold]Fetching alerts...[/bold]\n")

    limit = Prompt.ask("Number of alerts to show", default="10")
    try:
        limit = int(limit)
    except ValueError:
        limit = 10

    data, code = api_get(f"/alerts?limit={limit}")
    if code != 200:
        console.print(f"[red]API unreachable[/red]")
        Prompt.ask("Press Enter to continue")
        return

    alerts = data if isinstance(data, list) else []
    if not alerts:
        console.print("[yellow]No alerts found.[/yellow]")
    else:
        table = Table(title=f"Recent Alerts (last {len(alerts)})", show_header=True, header_style="bold magenta")
        table.add_column("Time", style="dim")
        table.add_column("Severity", justify="center")
        table.add_column("Type")
        table.add_column("Src IP")
        table.add_column("Dst IP")
        table.add_column("Confidence", justify="right")
        table.add_column("Model")

        for a in alerts:
            sev = a.get("severity", "low")
            sev_color = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "green"}.get(sev, "white")
            table.add_row(
                a.get("timestamp", "")[:19],
                f"[{sev_color}]{sev}[/{sev_color}]",
                a.get("type", ""),
                a.get("src_ip", ""),
                a.get("dst_ip", ""),
                f"{a.get('confidence', 0):.1%}",
                a.get("model", ""),
            )
        console.print(table)

    Prompt.ask("\nPress Enter to continue")


def show_config():
    clear()
    show_banner()
    env = get_env()

    table = Table(title="Configuration", show_header=True, header_style="bold magenta")
    table.add_column("Key", style="cyan")
    table.add_column("Value")

    items = [
        ("Interface", env.get("interface", "eth0")),
        ("Mode", env.get("mode", "ids")),
        ("Kafka Broker", env.get("kafka_broker", "localhost:9092")),
        ("ES Host", env.get("es_host", "localhost")),
        ("ES Port", env.get("es_port", "9200")),
        ("Kibana Host", env.get("kibana_host", "localhost")),
        ("Kibana Port", env.get("kibana_port", "5601")),
        ("ML Workers", env.get("ml_inference_workers", "4")),
        ("NIDS Dir", str(NIDS_DIR)),
        ("Log Dir", str(LOG_DIR)),
        ("Model Dir", str(MODEL_DIR)),
        ("Config Dir", str(CONFIG_DIR)),
    ]

    for key, val in items:
        table.add_row(key, str(val))

    console.print(table)

    if Confirm.ask("\nEdit settings?", default=False):
        edit_config(env)

    Prompt.ask("\nPress Enter to continue")


def edit_config(env):
    console.print("\n[bold yellow]Leave blank to keep current value[/bold yellow]")
    for key in ["interface", "mode", "kafka_broker", "es_host", "es_port", "kibana_host", "kibana_port", "ml_inference_workers", "api_host", "api_port", "api_url", "kafka_url", "es_url", "kibana_url"]:
        current = env.get(key, "")
        new_val = Prompt.ask(f"{key}", default=current)
        if new_val and new_val != current:
            env[key] = new_val

    if Confirm.ask("Save changes?", default=True):
        save_env(env)
        console.print("[green]Configuration saved.[/green]")
        time.sleep(1)


def show_quick_actions():
    clear()
    show_banner()
    console.print("\n[bold]Quick Actions[/bold]\n")

    actions = [
        ("1", "Start Full NIDS Stack", "./scripts/ai_nids.sh start"),
        ("2", "Stop NIDS Stack", "./scripts/ai_nids.sh stop"),
        ("3", "Show Component Status", "./scripts/ai_nids.sh status"),
        ("4", "Train ML Models", "./scripts/ai_nids.sh train"),
        ("5", "Update Suricata Rules", "./scripts/ai_nids.sh update"),
        ("6", "Generate Detection Report", "./scripts/ai_nids.sh report"),
        ("7", "Start API Server (make run)", "make run"),
        ("8", "Launch Web GUI Dashboard", "make gui"),
        ("9", "Back to Main Menu", None),
    ]

    table = Table(show_header=False, box=None)
    table.add_column("Key", style="bold cyan", width=4)
    table.add_column("Action")
    table.add_column("Command", style="dim")

    for key, label, cmd in actions:
        table.add_row(key, label, cmd or "")

    console.print(table)

    choice = Prompt.ask("\nSelect action", choices=[a[0] for a in actions], default="9")
    selected = next(a for a in actions if a[0] == choice)

    if selected[2]:
        console.print(f"\n[bold]Running:[/bold] {selected[1]} ...\n")
        out, rc = run(selected[2], capture=True)
        if out:
            console.print(out[:2000])
        if rc != 0 and not out:
            console.print(f"[yellow]Command exited with code {rc}[/yellow]")
        Prompt.ask("\nPress Enter to continue")


def interactive_setup():
    clear()
    show_banner()
    console.print("\n[bold]Project Setup & Installation[/bold]\n")

    steps = [
        ("Create virtual environment", "make install"),
        ("Start API server", "make run"),
        ("Install system dependencies + NIDS tools", "./scripts/ai_nids.sh install"),
        ("Configure directories and sample configs", "./scripts/ai_nids.sh setup"),
        ("Train ML detection models", "./scripts/ai_nids.sh train"),
        ("Build standalone executable", "make compile"),
        ("Install systemd user service", "make service-install"),
    ]

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("#", justify="right")
    table.add_column("Step")
    table.add_column("Command", style="dim")

    for idx, (label, cmd) in enumerate(steps, 1):
        table.add_row(str(idx), label, cmd)

    console.print(table)

    choice = Prompt.ask("\nSelect step to run (or 'q' to quit)", default="q")
    if choice.lower() == "q":
        return

    try:
        idx = int(choice) - 1
        if 0 <= idx < len(steps):
            cmd = steps[idx][1]
            console.print(f"\n[bold]Running:[/bold] {cmd}\n")
            run(cmd)
            Prompt.ask("\nPress Enter to continue")
    except ValueError:
        pass


def live_monitor_simple():
    clear()
    show_banner()
    console.print("\n[bold cyan]Live Monitor[/bold cyan] (refreshes every 2s, Ctrl+C to exit)\n")
    try:
        while True:
            data, code = api_get("/status")
            if code == 200 or data:
                console.print(f"[green]Overall:[/green] {data.get('overall', 'unknown')}")
                console.print(f"[green]Alerts:[/green] {data.get('alert_count', 0)}")
                running = sum(1 for c in data.get("components", []) if c.get("status") == "running")
                total = len(data.get("components", []))
                console.print(f"[green]Components:[/green] {running}/{total} running")
            else:
                # Fallback to mock data
                import random
                data = mock_status()
                console.print("[yellow]Using mock data (no API)[/yellow]\n")
            time.sleep(2)
            clear()
            show_banner()
            console.print("\n[bold cyan]Live Monitor[/bold cyan] (refreshes every 2s, Ctrl+C to exit)\n")
    except KeyboardInterrupt:
        pass


def main_menu():
    while True:
        clear()
        show_banner()

        menu = Table(show_header=False, box=None, padding=(0, 2))
        menu.add_column("Key", style="bold cyan", width=4)
        menu.add_column("Option")
        menu.add_column("Description", style="dim")

        options = [
            ("1", "Status", "View component status and health"),
            ("2", "Alerts", "Browse recent alerts"),
            ("3", "Configuration", "View / edit settings"),
            ("4", "Quick Actions", "Run start / stop / train / update"),
            ("5", "Live Monitor", "Auto-refreshing status view"),
            ("6", "Setup Wizard", "Step-by-step installation guide"),
            ("7", "Exit", "Close dashboard"),
        ]

        for key, label, desc in options:
            menu.add_row(key, label, desc)

        console.print(menu)

        choice = Prompt.ask("\nSelect option", choices=[o[0] for o in options], default="7")

        if choice == "1":
            show_status()
        elif choice == "2":
            show_alerts()
        elif choice == "3":
            show_config()
        elif choice == "4":
            show_quick_actions()
        elif choice == "5":
            live_monitor_simple()
            console.print("[yellow]Live Monitor disabled (requires Layout import)[/yellow]")
            Prompt.ask("\nPress Enter to continue")
        elif choice == "6":
            interactive_setup()
        elif choice == "7":
            clear()
            console.print("[bold green]Goodbye![/bold green]")
            sys.exit(0)


def main():
    try:
        main_menu()
    except KeyboardInterrupt:
        clear()
        console.print("\n[bold green]Goodbye![/bold green]")
        sys.exit(0)


if __name__ == "__main__":
    main()
