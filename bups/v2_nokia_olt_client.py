#!/usr/bin/env python3
"""
Nokia LightSpan MF OLT CLI Client
===================================
A command-line client for retrieving telemetry and configuration
data from Nokia LightSpan MF series OLTs (MF-14, MF-5, MF-2)
via SSH using the ISAM CLI.

Usage Examples:
    # Pull running config
    python nokia_olt_client.py --host 192.168.1.1 -u isadmin -p secret config

    # Get all telemetry
    python nokia_olt_client.py --host 192.168.1.1 -u isadmin -p secret telemetry --all

    # Get specific telemetry: ONT optics
    python nokia_olt_client.py --host 192.168.1.1 -u isadmin -p secret telemetry --optics

    # Query a specific ONT
    python nokia_olt_client.py --host 192.168.1.1 -u isadmin -p secret ont --slot 1 --port 1 --ont-id 5

    # Quick health check
    python nokia_olt_client.py --host 192.168.1.1 -u isadmin -p secret health

    # Interactive mode
    python nokia_olt_client.py --host 192.168.1.1 -u isadmin -p secret interactive

    # Save output to file
    python nokia_olt_client.py --host 192.168.1.1 -u isadmin -p secret config -o backup.txt

    # Telemetry as JSON
    python nokia_olt_client.py --host 192.168.1.1 -u isadmin -p secret telemetry --all --json data.json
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
DEFAULT_USER = "isadmin"
DEFAULT_PASS = "ANS#150"
DEFAULT_TIMEOUT = 30
DEFAULT_CMD_DELAY = 2.0  # seconds to wait after sending a command


# ──────────────────────────────────────────────
# Nokia LightSpan MF OLT — Telemetry Commands
# (ISAM CLI syntax)
# ──────────────────────────────────────────────
TELEMETRY_COMMANDS = {
    "optics": {
        "description": "ONT optical signal levels (Rx/Tx power, OLT Rx)",
        "commands": [
            "show equipment ont optics",
            "show equipment ont operational-data",
        ],
    },
    "ont-status": {
        "description": "ONT registration, operational status, and SW version",
        "commands": [
            "show equipment ont status",
            "show equipment ont sw-version",
        ],
    },
    "ont-detail": {
        "description": "ONT interface and UNI port details",
        "commands": [
            "show equipment ont interface",
            "show equipment ont slot",
        ],
    },
    "pon": {
        "description": "PON link statistics and port details",
        "commands": [
            "show equipment pon-link detail",
            "show interface port pon:*",
        ],
    },
    "uplink": {
        "description": "Uplink/network port statistics",
        "commands": [
            "show interface port nt-a:sfp:*",
            "show interface port nt-a:xfp:*",
        ],
    },
    "alarms": {
        "description": "Active alarms and alarm log",
        "commands": [
            "show alarm current",
            "show alarm log",
        ],
    },
    "cpu": {
        "description": "CPU and memory utilization",
        "commands": [
            "show equipment diagnostics sw",
        ],
    },
    "temperature": {
        "description": "Hardware temperature readings",
        "commands": [
            "show equipment temperature",
            "show equipment diagnostics hw",
        ],
    },
    "inventory": {
        "description": "Shelf, slot, card, and SFP inventory",
        "commands": [
            "show equipment shelf",
            "show equipment slot",
            "show equipment slot detail",
            "show equipment sfp inventory",
        ],
    },
    "vlan": {
        "description": "VLAN and residential bridge status",
        "commands": [
            "show vlan",
            "show vlan residential-bridge",
            "show vlan bridge-port-fdb",
        ],
    },
    "ont-perf": {
        "description": "ONT performance monitoring (15-min / 24-hr bins)",
        "commands": [
            "show equipment ont pm-data",
        ],
    },
    "pon-perf": {
        "description": "PON link performance monitoring",
        "commands": [
            "show equipment pon-link pm-data",
        ],
    },
    "service": {
        "description": "Service and QoS profile bindings on ONTs",
        "commands": [
            "show service port-using ont",
        ],
    },
}

# ──────────────────────────────────────────────
# Nokia LightSpan MF OLT — Configuration Commands
# ──────────────────────────────────────────────
CONFIG_COMMANDS = {
    "running": {
        "description": "Full running configuration",
        "commands": [
            "admin display-config",
        ],
    },
    "equipment": {
        "description": "Equipment/hardware configuration",
        "commands": [
            "info configure equipment",
        ],
    },
    "qos": {
        "description": "QoS interface and policy configuration",
        "commands": [
            "info configure qos",
        ],
    },
    "bridge": {
        "description": "Bridge and VLAN configuration",
        "commands": [
            "info configure bridge",
        ],
    },
    "interface": {
        "description": "Interface and port configuration",
        "commands": [
            "info configure interface",
        ],
    },
    "ont-profile": {
        "description": "ONT profile and provisioning templates",
        "commands": [
            "info configure equipment ont-profile",
            "info configure equipment ont-type",
        ],
    },
    "vlan-config": {
        "description": "VLAN port and tagging configuration",
        "commands": [
            "info configure vlan",
        ],
    },
    "system": {
        "description": "System-level configuration (hostname, NTP, SNMP, etc.)",
        "commands": [
            "info configure system",
        ],
    },
}


class NokiaLightSpanClient:
    """SSH client for Nokia LightSpan MF OLT devices (ISAM CLI)."""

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
            # Wait for initial prompt / MOTD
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
        Handles ISAM CLI pagination ('press any key' / '--more--').
        """
        if delay is None:
            delay = self.cmd_delay

        self.log(f"  >> {command}")
        self.shell.send(command + "\n")
        time.sleep(delay)

        output = ""
        max_pages = 200  # safety limit for pagination loops
        page = 0

        while page < max_pages:
            if self.shell.recv_ready():
                chunk = self.shell.recv(65535).decode("utf-8", errors="replace")
                output += chunk

                # Handle ISAM pagination prompts
                if re.search(
                    r"--more--|press any key|<ctrlC>|<cr>|---more---",
                    chunk, re.IGNORECASE
                ):
                    self.shell.send(" ")
                    time.sleep(0.3)
                    page += 1
                    continue
            else:
                # Short wait then check if more data arrives
                time.sleep(0.5)
                if not self.shell.recv_ready():
                    break

        # Clean up
        output = self._clean_output(output)
        return output

    def enable_cli_environment(self):
        """
        Set up the CLI session for scripting:
        - Disable pagination
        - Suppress alarm popups
        """
        setup_cmds = [
            "environment inhibit-alarms",        # suppress alarm popups in session
            "environment no more",               # disable --more-- pagination
            "environment print terminal-length 0",
        ]
        for cmd in setup_cmds:
            try:
                self.send_command(cmd, delay=1.0)
            except Exception:
                pass  # not all firmware versions support every variant

    # ── Targeted ONT Query ────────────────────

    def get_ont_telemetry(self, shelf=1, slot=None, port=None, ont_id=None):
        """
        Retrieve telemetry for a specific ONT or a range.
        Uses LightSpan addressing: shelf/slot/port/ont-id
        e.g. 1/1/1/1 = shelf 1, slot 1, pon-link 1, ont 1
        """
        results = {}
        base = f"{shelf}"
        if slot is not None:
            base += f"/{slot}"
        if port is not None:
            base += f"/{port}"

        ont_cmds = [
            f"show equipment ont optics {base}",
            f"show equipment ont operational-data {base}",
            f"show equipment ont status {base}",
        ]

        if ont_id is not None:
            full_path = f"{base}/{ont_id}"
            ont_cmds = [
                f"show equipment ont optics {full_path}",
                f"show equipment ont operational-data {full_path}",
                f"show equipment ont status {full_path}",
                f"show equipment ont interface {full_path}",
                f"show equipment ont sw-version {full_path}",
            ]

        for cmd in ont_cmds:
            output = self.send_command(cmd)
            results[cmd] = output.strip()

        return results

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
        section: 'running', 'equipment', 'qos', 'bridge', etc.
        """
        if section not in CONFIG_COMMANDS:
            print(f"[WARN] Unknown config section: {section}")
            return {}

        entry = CONFIG_COMMANDS[section]
        results = {"description": entry["description"], "outputs": {}}
        for cmd in entry["commands"]:
            # Config dumps can be large; give extra time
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
    width = 72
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


def timestamp_filename(prefix="lightspan", ext="txt"):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"{prefix}_{ts}.{ext}"


# ──────────────────────────────────────────────
# CLI Sub-command Handlers
# ──────────────────────────────────────────────

def cmd_telemetry(args, client):
    """Handle the 'telemetry' subcommand."""
    categories = []
    if args.all:
        categories = list(TELEMETRY_COMMANDS.keys())
    else:
        for cat in TELEMETRY_COMMANDS:
            flag = cat.replace("-", "_")  # argparse converts hyphens to underscores
            if getattr(args, flag, False):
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

    full_output = f"Nokia LightSpan MF OLT Telemetry — {client.host}\n"
    full_output += f"Collected: {datetime.now().isoformat()}\n\n"
    for cat, data in results.items():
        full_output += format_section(cat.upper(), data)

    print(full_output)

    if args.output:
        save_output(full_output, args.output)
    if args.json:
        json_data = {
            "host": client.host,
            "timestamp": datetime.now().isoformat(),
            "platform": "Nokia LightSpan MF",
            "telemetry": {},
        }
        for cat, data in results.items():
            json_data["telemetry"][cat] = {
                "description": data["description"],
                "commands": {
                    cmd: out.strip() for cmd, out in data["outputs"].items()
                },
            }
        with open(args.json, "w") as f:
            json.dump(json_data, f, indent=2)
        print(f"[OK] JSON saved to {args.json}")


def cmd_ont(args, client):
    """Handle the 'ont' subcommand — query specific ONT(s)."""
    print(f"\n🔍  Querying ONT: shelf={args.shelf} slot={args.slot} "
          f"port={args.port} ont={args.ont_id}\n")

    client.connect()
    client.enable_cli_environment()
    results = client.get_ont_telemetry(
        shelf=args.shelf,
        slot=args.slot,
        port=args.port,
        ont_id=args.ont_id,
    )
    client.disconnect()

    full_output = f"Nokia LightSpan MF — ONT Query — {client.host}\n"
    full_output += f"Target: {args.shelf}/{args.slot}/{args.port}"
    if args.ont_id:
        full_output += f"/{args.ont_id}"
    full_output += f"\nCollected: {datetime.now().isoformat()}\n\n"

    for cmd, output in results.items():
        full_output += f"--- [ {cmd} ] ---\n"
        full_output += (output if output else "(no output)") + "\n\n"

    print(full_output)

    if args.output:
        save_output(full_output, args.output)


def cmd_config(args, client):
    """Handle the 'config' subcommand."""
    section = args.section

    print(f"\n📋  Pulling configuration: {section}\n")

    client.connect()
    client.enable_cli_environment()
    result = client.get_config(section)
    client.disconnect()

    full_output = f"Nokia LightSpan MF OLT Configuration — {client.host}\n"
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

    print(f"\n🔧  Interactive session to {client.host} (Nokia LightSpan MF)")
    print("    Type commands to execute on the OLT.")
    print("    Type 'quit' or 'exit' to disconnect.\n")

    session_log = []

    try:
        while True:
            try:
                cmd = input("lightspan> ").strip()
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
        content += f"Platform: Nokia LightSpan MF\n"
        content += f"Date: {datetime.now().isoformat()}\n\n"
        for entry in session_log:
            content += f">>> {entry['command']}\n{entry['output']}\n\n"
        save_output(content, args.output)


def cmd_health(args, client):
    """Quick health check — CPU, memory, temperature, alarms, shelf inventory."""
    categories = ["cpu", "temperature", "alarms", "inventory"]

    print(f"\n🩺  Running health check on {client.host}\n")

    client.connect()
    client.enable_cli_environment()
    results = client.get_telemetry(categories)
    client.disconnect()

    full_output = f"Nokia LightSpan MF OLT Health Check — {client.host}\n"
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
        description="Nokia LightSpan MF OLT CLI Client — Telemetry & Configuration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --host 10.0.0.1 -u isadmin -p secret config
  %(prog)s --host 10.0.0.1 -u isadmin -p secret config --section equipment -o equip.txt
  %(prog)s --host 10.0.0.1 -u isadmin -p secret telemetry --all
  %(prog)s --host 10.0.0.1 -u isadmin -p secret telemetry --optics --alarms
  %(prog)s --host 10.0.0.1 -u isadmin -p secret telemetry --all --json data.json
  %(prog)s --host 10.0.0.1 -u isadmin -p secret ont --slot 1 --port 1 --ont-id 5
  %(prog)s --host 10.0.0.1 -u isadmin -p secret health
  %(prog)s --host 10.0.0.1 -u isadmin -p secret interactive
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

    # --- ont ---
    p_ont = subparsers.add_parser(
        "ont",
        help="Query a specific ONT (by shelf/slot/port/ont-id)",
    )
    p_ont.add_argument("--shelf", type=int, default=1,
                        help="Shelf number (default: 1)")
    p_ont.add_argument("--slot", type=int, required=True,
                        help="Slot number (e.g. 1-14)")
    p_ont.add_argument("--port", type=int, required=True,
                        help="PON port number")
    p_ont.add_argument("--ont-id", type=int, default=None,
                        help="Specific ONT ID (optional; omit for all ONTs on port)")
    p_ont.add_argument("--output", "-o", metavar="FILE",
                        help="Save output to a text file")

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
        help="Quick health check (CPU, temp, alarms, inventory)",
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
        print("-" * 72)
        for cat, info in TELEMETRY_COMMANDS.items():
            cmds = ", ".join(info["commands"])
            print(f"  --{cat:15s}  {info['description']}")
            print(f"   {'':15s}  Commands: {cmds}")
        print(f"\n📋  Config Sections (use with: config --section <name>):")
        print("-" * 72)
        for sec, info in CONFIG_COMMANDS.items():
            cmds = ", ".join(info["commands"])
            print(f"  {sec:15s}  {info['description']}")
            print(f"   {'':15s}  Commands: {cmds}")
        print()
        return

    # Build the client
    client = NokiaLightSpanClient(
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
        "ont": cmd_ont,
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
