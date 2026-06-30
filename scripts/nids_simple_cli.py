#!/usr/bin/env python3
"""
AI-NIDS Simple CLI - Quick interface for common operations
Works standalone without API key - connects to local mock data
"""

import json
import random
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.prompt import Prompt
except ImportError:
    print("Error: 'rich' library is required. Install: pip install rich")
    sys.exit(1)

console = Console()
API_URL = "http://127.0.0.1:27000"


def api_get(path):
    """Fetch from API, fall back to mock data if API unavailable."""
    try:
        import urllib.request
        with urllib.request.urlopen(f"{API_URL}{path}", timeout=2) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return None


def mock_status():
    """Generate mock status data for standalone mode."""
    return {
        "overall": "healthy",
        "components": [
            {"name": "api", "status": "running", "pid": 27000, "binary_path": "python3"},
            {"name": "gui", "status": "running", "pid": 27000, "binary_path": "python3"},
        ],
        "alert_count": random.randint(100, 500),
        "interface": "eth0",
        "mode": "ids",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def mock_alerts():
    """Generate mock alerts for standalone mode."""
    types = ['DDoS Flood', 'Port Scan', 'SQL Injection', 'Brute Force', 'C2 Beacon', 'XSS Attempt']
    severities = ['critical', 'high', 'medium', 'low']
    return [{
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "alert_id": f"NIDS-{random.randint(10000, 99999)}",
        "type": random.choice(types),
        "severity": random.choice(severities),
        "src_ip": f"{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}",
        "dst_ip": "192.168.1.1",
        "dst_port": random.choice([80, 443, 22, 3306, 27000]),
        "protocol": random.choice(["TCP", "UDP", "ICMP"]),
        "confidence": round(random.uniform(0.70, 0.99), 2),
        "model": random.choice(["RandomForest", "LSTM", "Autoencoder"]),
        "action": random.choice(["blocked", "logged"]),
    } for _ in range(random.randint(5, 10))]


def cmd_start():
    """Start NIDS services."""
    clear()
    console.print(Panel("[bold]Start Services[/bold]", border_style="green"))
    console.print("\n[1] Start Full NIDS Stack (requires setup)")
    console.print("[2] Start Standalone GUI (no API key)")
    console.print("[3] Start API Server only")
    console.print("[4] Cancel\n")
    
    choice = Prompt.ask("Select", choices=["1", "2", "3", "4"], default="4")
    
    if choice == "1":
        subprocess.Popen("nohup ./scripts/ai_nids.sh start > /dev/null 2>&1 &", shell=True)
        console.print("[green]NIDS stack starting...[/green]")
        Prompt.ask("\nPress Enter to continue")
    elif choice == "2":
        console.print("[green]Starting standalone GUI...[/green]")
        subprocess.Popen("nohup python3 scripts/nids_gui_standalone.py > /dev/null 2>&1 &", shell=True)
        console.print("[green]Open: http://localhost:27000[/green]")
        Prompt.ask("\nPress Enter to continue")
    elif choice == "3":
        console.print("[green]Starting API server...[/green]")
        subprocess.Popen("nohup .venv/bin/uvicorn src.nids_api:app --host 0.0.0.0 --port 27000 > /dev/null 2>&1 &", shell=True)
        console.print("[green]Open: http://localhost:27000[/green]")
        Prompt.ask("\nPress Enter to continue")


def cmd_status():
    """Show status."""
    clear()
    console.print(Panel("[bold]System Status[/bold]", border_style="cyan"))
    
    data = api_get("/status") or mock_status()
    
    table = Table(show_header=True)
    table.add_column("Component", style="cyan")
    table.add_column("Status")
    table.add_column("PID")
    
    for c in data.get("components", []):
        status = c.get("status", "unknown")
        color = "green" if status == "running" else "red"
        table.add_row(c.get("name", ""), f"[{color}]{status}[/{color}]", str(c.get("pid") or "-"))
    
    console.print(table)
    console.print(f"\n[bold]Overall:[/bold] {data.get('overall')}")
    console.print(f"[bold]Alerts:[/bold] {data.get('alert_count')}")
    console.print(f"[bold]Interface:[/bold] {data.get('interface')}")
    console.print(f"[bold]Mode:[/bold] {data.get('mode')}")
    Prompt.ask("\nPress Enter to continue")


def cmd_alerts():
    """Show recent alerts."""
    clear()
    console.print(Panel("[bold]Recent Alerts[/bold]", border_style="magenta"))
    
    data = api_get("/alerts") or mock_alerts()
    
    table = Table(show_header=True)
    table.add_column("Severity")
    table.add_column("Type")
    table.add_column("Source")
    table.add_column("Confidence")
    
    for a in data[:10] if isinstance(data, list) else []:
        sev = a.get("severity", "low")
        color = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "green"}.get(sev, "white")
        table.add_row(f"[{color}]{sev}[/{color}]", a.get("type", ""), a.get("src_ip", ""), f"{a.get('confidence', 0):.1%}")
    
    console.print(table)
    Prompt.ask("\nPress Enter to continue")


def cmd_config():
    """Show configuration."""
    clear()
    console.print(Panel("[bold]Configuration[/bold]", border_style="blue"))
    
    env_file = Path.home() / ".ai_nids" / ".env"
    env = {}
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k, _, v = line.partition("=")
                env[k.strip()] = v.strip()
    
    for k, v in list(env.items())[:8]:
        console.print(f"{k}: {v}")
    
    if not env:
        console.print("[yellow]No config file found. Run: make install[/yellow]")
    Prompt.ask("\nPress Enter to continue")


def cmd_gui():
    """Launch web GUI."""
    clear()
    console.print(Panel("[bold]Web GUI Dashboard[/bold]", border_style="cyan"))
    console.print("\n[1] Full GUI (with API backend)")
    console.print("[2] Standalone GUI (no API key)")
    console.print("[3] Cancel\n")
    
    choice = Prompt.ask("Select", choices=["1", "2", "3"], default="3")
    
    if choice == "1":
        console.print("[green]Starting API server...[/green]")
        subprocess.Popen("nohup .venv/bin/uvicorn src.nids_api:app --host 0.0.0.0 --port 27000 > /dev/null 2>&1 &", shell=True)
        console.print("Open: http://localhost:27000/gui")
        Prompt.ask("\nPress Enter to continue")
    elif choice == "2":
        console.print("[green]Starting standalone GUI...[/green]")
        subprocess.Popen("nohup python3 scripts/nids_gui_standalone.py > /dev/null 2>&1 &", shell=True)
        console.print("[green]Open: http://localhost:27000[/green]")
        Prompt.ask("\nPress Enter to continue")


def cmd_quick():
    """Show quick commands."""
    clear()
    console.print(Panel("[bold]Quick Commands[/bold]", border_style="yellow"))
    
    commands = Table(show_header=False)
    commands.add_column("Action")
    commands.add_column("Command")
    
    cmds = [
        ("Install & setup", "make install"),
        ("Start API server", "make run"),
        ("Start standalone GUI", "make gui-standalone"),
        ("Start full stack", "./scripts/ai_nids.sh start"),
        ("Stop services", "./scripts/ai_nids.sh stop"),
        ("Clean project", "make clean"),
    ]
    
    for action, cmd in cmds:
        commands.add_row(action, f"[dim]{cmd}[/dim]")
    
    console.print(commands)
    Prompt.ask("\nPress Enter to continue")


def clear():
    console.clear()


def main():
    while True:
        clear()
        console.print(Panel("""
[bold cyan]AI-NIDS Simple CLI[/bold cyan]
[cyan]Quick access to all features[/cyan]
""", border_style="cyan"))
        
        menu = Table(show_header=False, box=None)
        menu.add_column("Key", style="bold green", width=4)
        menu.add_column("Action")
        
        options = [
            ("1", "Start Services"),
            ("2", "View Status"),
            ("3", "View Alerts"),
            ("4", "View Config"),
            ("5", "Launch Web GUI"),
            ("6", "Quick Commands"),
            ("7", "Exit"),
        ]
        
        for k, label in options:
            menu.add_row(k, label)
        
        console.print(menu)
        
        choice = Prompt.ask("\nSelect", choices=[o[0] for o in options], default="7")
        
        if choice == "1":
            cmd_start()
        elif choice == "2":
            cmd_status()
        elif choice == "3":
            cmd_alerts()
        elif choice == "4":
            cmd_config()
        elif choice == "5":
            cmd_gui()
        elif choice == "6":
            cmd_quick()
        elif choice == "7":
            clear()
            console.print("[green]Goodbye![/green]")
            sys.exit(0)


if __name__ == "__main__":
    main()