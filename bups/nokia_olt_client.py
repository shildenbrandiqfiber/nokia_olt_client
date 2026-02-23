#!/usr/bin/env python3
"""
Nokia MK OLT CLI Client
========================
A command-line client for retrieving telemetry and configuration
data from Nokia (Alcatel-Lucent) MK series OLTs via SSH.

Usage Examples:
    # Pull running config
    python nokia_olt_client.py --host 192.168.1.1 -u admin -p admin123 config

    # Get all telemetry
    python nokia_olt_client.py --host 192.168.1.1 -u admin -p admin123 telemetry --all

    # Get specific telemetry: ONT optics
    python nokia_olt_client.py --host 192.168.1.1 -u admin -p admin123 telemetry --optics

    # Interactive mode
    python nokia_olt_client.py --host 192.168.1.1 -u admin -p admin123 interactive

    # Save output to file
    python nokia_olt_client.py --host 192.168.1.1 -u admin -p admin123 config -o backup.txt
"""

import argparse
import sys
import time
import re
import json
import os
from datetime import datetime

try:
    import paramiko
except ImportError:
    print("Error: paramiko is required. Install with: pip install paramiko")
    sys.exit(1)


# ──────────────────────────────────────────────
# Default Connection Settings
# ──────────────────────────────────────────────
DEFAULT_HOST = "192.168.1.1"
DEFAULT_PORT = 22
DEFAULT_USER = "admin"
DEFAULT_PASS = "admin"
DEFAULT_TIMEOUT = 30
DEFAULT_CMD_DELAY = 2.0  # seconds to wait after sending a command


# ──────────────────────────────────────────────
# Nokia MK OLT Command Definitions
# ──────────────────────────────────────────────
TELEMETRY_COMMANDS = {
    "optics": {
        "description": "ONT optical signal levels (Rx/Tx power, OLT Rx)",
        "commands": [
            "show equipment ont optics",
        ],
    },
    "status": {
        "description": "ONT operational status and uptime",
        "commands": [
            "show equipment ont status",
        ],
    },
    "interface": {
        "description": "ONT interface details and counters",
        "commands": [
            "show equipment ont interface",
        ],
    },
    "pon": {
        "description": "PON port statistics and utilization",
        "commands": [
            "show interface pon statistics",
            "show interface pon detail",
        ],
    },
    "ethernet": {
        "description": "Ethernet/uplink port statistics",
        "commands": [
            "show interface ethernet statistics",
        ],
    },
    "alarms": {
        "description": "Active alarms and alarm history",
        "commands": [
            "show alarm active",
            "show alarm history",
        ],
    },
    "cpu": {
        "description": "CPU and memory utilization",
        "commands": [
            "show processor",
            "show memory",
        ],
    },
    "temperature": {
        "description": "Hardware temperature readings",
        "commands": [
            "show equipment temperature",
        ],
    },
    "inventory": {
        "description": "Equipment shelf, slot, and card inventory",
        "commands": [
            "show equipment shelf",
            "show equipment slot",
            "show equipment card",
        ],
    },
    "vlan": {
        "description": "VLAN configuration and assignments",
        "commands": [
            "show vlan",
            "show vlan residential-bridge",
        ],
    },
    "performance": {
        "description": "Performance monitoring counters (15-min / 24-hr)",
        "commands": [
            "show performance-monitoring equipment ont",
        ],
    },
}

CONFIG_COMMANDS = {
    "running": {
        "description": "Full running configuration",
        "commands": [
            "admin display-config",
        ],
    },
    "equipment": {
        "description": "Equipment/hardware configuration only",
        "commands": [
            "info configure equipment",
        ],
    },
    "qos": {
        "description": "QoS policies and profiles",
        "commands": [
            "info configure qos",
        ],
    },
    "bridge": {
        "description": "Bridge/VLAN configuration",
        "commands": [
            "info configure bridge",
        ],
    },
}


class NokiaOLTClient:
    """SSH client for Nokia MK OLT devices."""

    def __init__(self, host, port, username, password, timeout=DEFAULT_TIMEOUT,
                 cmd_delay=DEFAULT_CMD_DELAY, verbose=False):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.timeout = timeout
        self.cmd_delay = cmd_delay
        self.verbose = verbose
        self.client = None
        self.shell = None

    def connect(self):
        """Establish SSH connection to the OLT."""
        self.log(f"Connecting to {self.host}:{self.port} as {self.username}...")
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                timeout=self.timeout,
                look_for_keys=False,
                allow_agent=False,
            )
            self.shell = self.client.invoke_shell(width=512, height=512)
            self.shell.settimeout(self.timeout)
            # Wait for the initial prompt / MOTD
            time.sleep(2)
            self._read_buffer()
            self.log("Connected successfully.")
        except paramiko.AuthenticationException:
            print(f"[ERROR] Authentication failed for {self.username}@{self.host}")
            sys.exit(1)
        except paramiko.SSHException as e:
            print(f"[ERROR] SSH error: {e}")
            sys.exit(1)
        except Exception as e:
            print(f"[ERROR] Connection failed: {e}")
            sys.exit(1)

    def disconnect(self):
        """Close the SSH connection."""
        if self.shell:
            self.shell.close()
        if self.client:
            self.client.close()
        self.log("Disconnected.")

    def send_command(self, command, delay=None):
        """
        Send a command and return the output.
        Handles Nokia CLI pagination ('press any key' / '--more--').
        """
        if delay is None:
            delay = self.cmd_delay

        self.log(f"  >> {command}")
        self.shell.send(command + "\n")
        time.sleep(delay)

        output = ""
        while True:
            if self.shell.recv_ready():
                chunk = self.shell.recv(65535).decode("utf-8", errors="replace")
                output += chunk

                # Handle pagination prompts
                if re.search(r"--more--|\bpress any key\b", chunk, re.IGNORECASE):
                    self.shell.send(" ")
                    time.sleep(0.5)
                    continue
            else:
                # Give a short extra wait to see if more data arrives
                time.sleep(0.5)
                if not self.shell.recv_ready():
                    break

        # Clean up ANSI escape codes and carriage returns
        output = self._clean_output(output)
        return output

    def enable_cli_environment(self):
        """
        Set up the CLI session for scripting:
        - Disable pagination so we get full output
        - Set terminal width
        """
        setup_cmds = [
            "environment no more",           # disable --more-- pagination
            "environment terminal-length 0",  # some firmware variants
        ]
        for cmd in setup_cmds:
            try:
                self.send_command(cmd, delay=1.0)
            except Exception:
                pass  # not all firmware supports every variant

    # ── Telemetry ─────────────────────────────

    def get_telemetry(self, categories=None):
        """
        Retrieve telemetry data for the specified categories.
        If categories is None or empty, retrieves all.
        Returns dict of {category: {command: output}}.
        """
        if not categories:
            categories = list(TELEMETRY_COMMANDS.keys())

        results = {}
        for cat in categories:
            if cat not in TELEMETRY_COMMANDS:
                print(f"[WARN] Unknown telemetry category: {cat}")
                continue
            entry = TELEMETRY_COMMANDS[cat]
            results[cat] = {"description": entry["description"], "outputs": {}}
            for cmd in entry["commands"]:
                output = self.send_command(cmd)
                results[cat]["outputs"][cmd] = output
        return results

    # ── Configuration ─────────────────────────

    def get_config(self, section="running"):
        """
        Pull configuration from the OLT.
        section: 'running', 'equipment', 'qos', 'bridge'
        """
        if section not in CONFIG_COMMANDS:
            print(f"[WARN] Unknown config section: {section}")
            return {}

        entry = CONFIG_COMMANDS[section]
        results = {"description": entry["description"], "outputs": {}}
        for cmd in entry["commands"]:
            output = self.send_command(cmd, delay=3.0)
            results["outputs"][cmd] = output
        return results

    # ── Helpers ────────────────────────────────

    def _read_buffer(self):
        """Drain any pending data from the shell buffer."""
        output = ""
        while self.shell.recv_ready():
            output += self.shell.recv(65535).decode("utf-8", errors="replace")
        return output

    @staticmethod
    def _clean_output(text):
        """Remove ANSI escape sequences and clean up whitespace."""
        ansi_escape = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|\r")
        return ansi_escape.sub("", text)

    def log(self, msg):
        if self.verbose:
            print(f"[LOG] {msg}")


# ──────────────────────────────────────────────
# Output Formatting / Saving
# ──────────────────────────────────────────────

def format_section(title, data):
    """Pretty-print a section of results."""
    width = 70
    lines = []
    lines.append("=" * width)
    lines.append(f"  {title}")
    lines.append("=" * width)
    if isinstance(data, dict):
        desc = data.get("description", "")
        if desc:
            lines.append(f"  ({desc})")
            lines.append("")
        for cmd, output in data.get("outputs", {}).items():
            lines.append(f"--- [ {cmd} ] ---")
            lines.append(output.strip() if output else "(no output)")
            lines.append("")
    else:
        lines.append(str(data))
    lines.append("")
    return "\n".join(lines)


def save_output(content, filepath):
    """Save output string to a file."""
    with open(filepath, "w") as f:
        f.write(content)
    print(f"[OK] Output saved to {filepath}")


def timestamp_filename(prefix="olt", ext="txt"):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"{prefix}_{ts}.{ext}"


# ──────────────────────────────────────────────
# CLI Sub-command Handlers
# ──────────────────────────────────────────────

def cmd_telemetry(args, client):
    """Handle the 'telemetry' subcommand."""
    # Determine which categories to query
    categories = []
    if args.all:
        categories = list(TELEMETRY_COMMANDS.keys())
    else:
        for cat in TELEMETRY_COMMANDS:
            if getattr(args, cat, False):
                categories.append(cat)

    if not categories:
        print("No telemetry category selected. Use --all or pick specific flags.")
        print("Available: " + ", ".join(f"--{c}" for c in TELEMETRY_COMMANDS))
        return

    print(f"\n📡  Retrieving telemetry: {', '.join(categories)}\n")

    client.connect()
    client.enable_cli_environment()
    results = client.get_telemetry(categories)
    client.disconnect()

    # Format output
    full_output = f"Nokia MK OLT Telemetry — {client.host}\n"
    full_output += f"Collected: {datetime.now().isoformat()}\n\n"
    for cat, data in results.items():
        full_output += format_section(cat.upper(), data)

    print(full_output)

    if args.output:
        save_output(full_output, args.output)
    if args.json:
        # Save a JSON-structured version
        json_path = args.json
        json_data = {
            "host": client.host,
            "timestamp": datetime.now().isoformat(),
            "telemetry": {},
        }
        for cat, data in results.items():
            json_data["telemetry"][cat] = {
                "description": data["description"],
                "commands": {
                    cmd: out.strip() for cmd, out in data["outputs"].items()
                },
            }
        with open(json_path, "w") as f:
            json.dump(json_data, f, indent=2)
        print(f"[OK] JSON saved to {json_path}")


def cmd_config(args, client):
    """Handle the 'config' subcommand."""
    section = args.section

    print(f"\n📋  Pulling configuration: {section}\n")

    client.connect()
    client.enable_cli_environment()
    result = client.get_config(section)
    client.disconnect()

    full_output = f"Nokia MK OLT Configuration — {client.host}\n"
    full_output += f"Section: {section}\n"
    full_output += f"Collected: {datetime.now().isoformat()}\n\n"
    full_output += format_section(section.upper(), result)

    print(full_output)

    if args.output:
        save_output(full_output, args.output)


def cmd_interactive(args, client):
    """Handle the 'interactive' subcommand — sends ad-hoc commands."""
    client.connect()
    client.enable_cli_environment()

    print(f"\n🔧  Interactive session to {client.host}")
    print("    Type commands to execute on the OLT.")
    print("    Type 'quit' or 'exit' to disconnect.\n")

    session_log = []

    try:
        while True:
            try:
                cmd = input("olt> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break

            if cmd.lower() in ("quit", "exit", "q"):
                break
            if not cmd:
                continue

            output = client.send_command(cmd)
            print(output)
            session_log.append({"command": cmd, "output": output.strip()})

    finally:
        client.disconnect()

    if args.output and session_log:
        content = f"Interactive Session Log — {client.host}\n"
        content += f"Date: {datetime.now().isoformat()}\n\n"
        for entry in session_log:
            content += f">>> {entry['command']}\n{entry['output']}\n\n"
        save_output(content, args.output)


def cmd_health(args, client):
    """Quick health check — CPU, memory, temperature, alarms."""
    categories = ["cpu", "temperature", "alarms"]

    print(f"\n🩺  Running health check on {client.host}\n")

    client.connect()
    client.enable_cli_environment()
    results = client.get_telemetry(categories)
    client.disconnect()

    full_output = f"Nokia MK OLT Health Check — {client.host}\n"
    full_output += f"Collected: {datetime.now().isoformat()}\n\n"
    for cat, data in results.items():
        full_output += format_section(cat.upper(), data)

    print(full_output)

    if args.output:
        save_output(full_output, args.output)


# ──────────────────────────────────────────────
# Argument Parser
# ──────────────────────────────────────────────

def build_parser():
    parser = argparse.ArgumentParser(
        prog="nokia_olt_client",
        description="Nokia MK OLT CLI Client — Telemetry & Configuration Retrieval",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --host 10.0.0.1 -u admin -p secret config
  %(prog)s --host 10.0.0.1 -u admin -p secret config --section equipment -o equip.txt
  %(prog)s --host 10.0.0.1 -u admin -p secret telemetry --all
  %(prog)s --host 10.0.0.1 -u admin -p secret telemetry --optics --alarms
  %(prog)s --host 10.0.0.1 -u admin -p secret telemetry --all --json telemetry.json
  %(prog)s --host 10.0.0.1 -u admin -p secret health
  %(prog)s --host 10.0.0.1 -u admin -p secret interactive
        """,
    )

    # ── Global / Connection Arguments ─────────
    conn = parser.add_argument_group("Connection")
    conn.add_argument("--host", "-H", default=DEFAULT_HOST,
                       help=f"OLT IP address or hostname (default: {DEFAULT_HOST})")
    conn.add_argument("--port", "-P", type=int, default=DEFAULT_PORT,
                       help=f"SSH port (default: {DEFAULT_PORT})")
    conn.add_argument("--username", "-u", default=DEFAULT_USER,
                       help=f"SSH username (default: {DEFAULT_USER})")
    conn.add_argument("--password", "-p", default=DEFAULT_PASS,
                       help=f"SSH password (default: {DEFAULT_PASS})")
    conn.add_argument("--timeout", "-t", type=int, default=DEFAULT_TIMEOUT,
                       help=f"Connection timeout in seconds (default: {DEFAULT_TIMEOUT})")
    conn.add_argument("--cmd-delay", type=float, default=DEFAULT_CMD_DELAY,
                       help=f"Delay after each command in seconds (default: {DEFAULT_CMD_DELAY})")
    conn.add_argument("--verbose", "-v", action="store_true",
                       help="Enable verbose/debug logging")

    # ── Subcommands ───────────────────────────
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # --- telemetry ---
    p_telem = subparsers.add_parser(
        "telemetry", aliases=["telem", "tel"],
        help="Retrieve telemetry data from the OLT",
    )
    p_telem.add_argument("--all", "-a", action="store_true",
                          help="Retrieve ALL telemetry categories")
    for cat, info in TELEMETRY_COMMANDS.items():
        p_telem.add_argument(f"--{cat}", action="store_true",
                              help=info["description"])
    p_telem.add_argument("--output", "-o", metavar="FILE",
                          help="Save output to a text file")
    p_telem.add_argument("--json", "-j", metavar="FILE",
                          help="Save structured output as JSON")

    # --- config ---
    p_config = subparsers.add_parser(
        "config", aliases=["cfg"],
        help="Pull configuration from the OLT",
    )
    p_config.add_argument("--section", "-s", default="running",
                           choices=list(CONFIG_COMMANDS.keys()),
                           help="Config section to retrieve (default: running)")
    p_config.add_argument("--output", "-o", metavar="FILE",
                           help="Save output to a text file")

    # --- interactive ---
    p_inter = subparsers.add_parser(
        "interactive", aliases=["shell", "cli"],
        help="Open an interactive command session",
    )
    p_inter.add_argument("--output", "-o", metavar="FILE",
                          help="Save session log to a text file")

    # --- health ---
    p_health = subparsers.add_parser(
        "health", aliases=["hc"],
        help="Quick health check (CPU, temp, alarms)",
    )
    p_health.add_argument("--output", "-o", metavar="FILE",
                           help="Save output to a text file")

    # --- list ---
    subparsers.add_parser(
        "list", aliases=["ls"],
        help="List available telemetry categories and config sections",
    )

    return parser


# ──────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────

def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    # Handle 'list' without connecting
    if args.command in ("list", "ls"):
        print("\n📡  Telemetry Categories:")
        for cat, info in TELEMETRY_COMMANDS.items():
            cmds = ", ".join(info["commands"])
            print(f"  --{cat:15s} {info['description']}")
            print(f"  {'':15s}   Commands: {cmds}")
        print("\n📋  Config Sections:")
        for sec, info in CONFIG_COMMANDS.items():
            cmds = ", ".join(info["commands"])
            print(f"  {sec:15s} {info['description']}")
            print(f"  {'':15s}   Commands: {cmds}")
        print()
        return

    # Build the client
    client = NokiaOLTClient(
        host=args.host,
        port=args.port,
        username=args.username,
        password=args.password,
        timeout=args.timeout,
        cmd_delay=args.cmd_delay,
        verbose=args.verbose,
    )

    # Dispatch to the right handler
    dispatch = {
        "telemetry": cmd_telemetry, "telem": cmd_telemetry, "tel": cmd_telemetry,
        "config": cmd_config, "cfg": cmd_config,
        "interactive": cmd_interactive, "shell": cmd_interactive, "cli": cmd_interactive,
        "health": cmd_health, "hc": cmd_health,
    }

    handler = dispatch.get(args.command)
    if handler:
        handler(args, client)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
