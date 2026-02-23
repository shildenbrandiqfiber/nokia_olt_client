#!/usr/bin/env python3
"""
Nokia LightSpan MF OLT — NETCONF Client
==========================================
A command-line NETCONF client for retrieving telemetry and configuration
data from Nokia LightSpan MF series OLTs (MF-14, MF-5, MF-2).

Uses ncclient to communicate over NETCONF (RFC 6241) with the OLT's
YANG data models.

Requirements:
    pip install ncclient lxml

Usage Examples:
    # Pull full running config
    python nokia_olt_client.py --host 10.0.0.1 -u isadmin -p secret config

    # Pull specific config section
    python nokia_olt_client.py --host 10.0.0.1 -u isadmin -p secret config --section equipment

    # Get all telemetry
    python nokia_olt_client.py --host 10.0.0.1 -u isadmin -p secret telemetry --all

    # Get ONT optics and alarms
    python nokia_olt_client.py --host 10.0.0.1 -u isadmin -p secret telemetry --optics --alarms

    # Query a specific ONT
    python nokia_olt_client.py --host 10.0.0.1 -u isadmin -p secret ont --slot 1 --port 1 --ont-id 5

    # Health check
    python nokia_olt_client.py --host 10.0.0.1 -u isadmin -p secret health

    # Discover server capabilities
    python nokia_olt_client.py --host 10.0.0.1 -u isadmin -p secret capabilities

    # Send a raw RPC from file
    python nokia_olt_client.py --host 10.0.0.1 -u isadmin -p secret rpc --file my_filter.xml

    # Save any output
    python nokia_olt_client.py --host 10.0.0.1 -u isadmin -p secret telemetry --all -o telem.xml
    python nokia_olt_client.py --host 10.0.0.1 -u isadmin -p secret telemetry --all --json telem.json
"""

import argparse
import sys
import json
import os
from datetime import datetime

try:
    from ncclient import manager
    from ncclient.transport.errors import AuthenticationError, SSHError
    from ncclient.operations.errors import TimeoutExpiredError
except ImportError:
    print("Error: ncclient is required. Install with: pip install ncclient")
    sys.exit(1)

try:
    from lxml import etree
except ImportError:
    print("Error: lxml is required. Install with: pip install lxml")
    sys.exit(1)


# ──────────────────────────────────────────────
# Default Connection Settings
# ──────────────────────────────────────────────
DEFAULT_HOST = "192.168.1.1"
DEFAULT_PORT = 830
DEFAULT_USER = "isadmin"
DEFAULT_PASS = "ANS#150"
DEFAULT_TIMEOUT = 60

# Nokia LightSpan MF YANG namespace
# Adjust if your firmware uses a different module namespace
NOKIA_NS = "http://www.nokia.com/Fixed-Networks/BBA/yang"
ALU_NS = "urn:alcatel-lucent.com:sros:ns:yang:conf-r13"

# Namespace map used when building filters
NSMAP = {
    "nokia": NOKIA_NS,
    "alu": ALU_NS,
}


# ──────────────────────────────────────────────
# NETCONF Subtree Filters — Telemetry
# ──────────────────────────────────────────────
# These XML filters are sent inside <get> RPCs to retrieve
# operational state data from the OLT.
# Adjust tag names / namespaces to match your firmware's YANG models.
# ──────────────────────────────────────────────

TELEMETRY_FILTERS = {
    "optics": {
        "description": "ONT optical signal levels (Rx/Tx power, OLT Rx)",
        "filter": """
            <equipment xmlns="{ns}">
                <ont>
                    <optics/>
                </ont>
            </equipment>
        """,
    },
    "ont-status": {
        "description": "ONT registration status, serial numbers, and state",
        "filter": """
            <equipment xmlns="{ns}">
                <ont>
                    <status/>
                </ont>
            </equipment>
        """,
    },
    "ont-operational": {
        "description": "ONT operational data (uptime, version, distance)",
        "filter": """
            <equipment xmlns="{ns}">
                <ont>
                    <operational-data/>
                </ont>
            </equipment>
        """,
    },
    "ont-interface": {
        "description": "ONT UNI port and interface details",
        "filter": """
            <equipment xmlns="{ns}">
                <ont>
                    <interface/>
                </ont>
            </equipment>
        """,
    },
    "ont-sw-version": {
        "description": "ONT firmware/software versions",
        "filter": """
            <equipment xmlns="{ns}">
                <ont>
                    <sw-version/>
                </ont>
            </equipment>
        """,
    },
    "pon": {
        "description": "PON link state and statistics",
        "filter": """
            <equipment xmlns="{ns}">
                <pon-link>
                    <detail/>
                </pon-link>
            </equipment>
        """,
    },
    "alarms": {
        "description": "Active alarms on the OLT",
        "filter": """
            <alarm xmlns="{ns}">
                <current/>
            </alarm>
        """,
    },
    "alarm-log": {
        "description": "Historical alarm log entries",
        "filter": """
            <alarm xmlns="{ns}">
                <log/>
            </alarm>
        """,
    },
    "inventory": {
        "description": "Shelf, slot, card, and SFP inventory",
        "filter": """
            <equipment xmlns="{ns}">
                <shelf/>
                <slot/>
                <sfp>
                    <inventory/>
                </sfp>
            </equipment>
        """,
    },
    "temperature": {
        "description": "Hardware temperature and diagnostics",
        "filter": """
            <equipment xmlns="{ns}">
                <temperature/>
                <diagnostics>
                    <hw/>
                </diagnostics>
            </equipment>
        """,
    },
    "cpu": {
        "description": "CPU and memory utilization",
        "filter": """
            <equipment xmlns="{ns}">
                <diagnostics>
                    <sw/>
                </diagnostics>
            </equipment>
        """,
    },
    "vlan": {
        "description": "VLAN state and bridge port forwarding DB",
        "filter": """
            <vlan xmlns="{ns}">
                <residential-bridge/>
                <bridge-port-fdb/>
            </vlan>
        """,
    },
    "ont-perf": {
        "description": "ONT performance monitoring counters",
        "filter": """
            <equipment xmlns="{ns}">
                <ont>
                    <pm-data/>
                </ont>
            </equipment>
        """,
    },
    "pon-perf": {
        "description": "PON link performance monitoring counters",
        "filter": """
            <equipment xmlns="{ns}">
                <pon-link>
                    <pm-data/>
                </pon-link>
            </equipment>
        """,
    },
    "service": {
        "description": "Service port bindings on ONTs",
        "filter": """
            <service xmlns="{ns}">
                <port-using>
                    <ont/>
                </port-using>
            </service>
        """,
    },
    "interface": {
        "description": "Interface port operational state",
        "filter": """
            <interface xmlns="{ns}">
                <port/>
            </interface>
        """,
    },
}

# ──────────────────────────────────────────────
# NETCONF Subtree Filters — Configuration
# ──────────────────────────────────────────────
# Used with <get-config source="running"> to pull config sections.
# ──────────────────────────────────────────────

CONFIG_FILTERS = {
    "running": {
        "description": "Full running configuration (no filter)",
        "filter": None,  # None = retrieve entire config
    },
    "equipment": {
        "description": "Equipment/hardware configuration",
        "filter": """
            <configure xmlns="{ns}">
                <equipment/>
            </configure>
        """,
    },
    "qos": {
        "description": "QoS policies and profiles",
        "filter": """
            <configure xmlns="{ns}">
                <qos/>
            </configure>
        """,
    },
    "bridge": {
        "description": "Bridge and VLAN configuration",
        "filter": """
            <configure xmlns="{ns}">
                <bridge/>
            </configure>
        """,
    },
    "interface": {
        "description": "Interface and port configuration",
        "filter": """
            <configure xmlns="{ns}">
                <interface/>
            </configure>
        """,
    },
    "ont-profile": {
        "description": "ONT profiles and provisioning templates",
        "filter": """
            <configure xmlns="{ns}">
                <equipment>
                    <ont-profile/>
                    <ont-type/>
                </equipment>
            </configure>
        """,
    },
    "vlan-config": {
        "description": "VLAN and tagging configuration",
        "filter": """
            <configure xmlns="{ns}">
                <vlan/>
            </configure>
        """,
    },
    "system": {
        "description": "System-level settings (hostname, NTP, SNMP, etc.)",
        "filter": """
            <configure xmlns="{ns}">
                <system/>
            </configure>
        """,
    },
}


# ──────────────────────────────────────────────
# NETCONF Client
# ──────────────────────────────────────────────

class NokiaLightSpanNetconf:
    """NETCONF client for Nokia LightSpan MF OLTs."""

    def __init__(self, host, port, username, password, timeout=DEFAULT_TIMEOUT,
                 namespace=NOKIA_NS, verbose=False, hostkey_verify=False):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.timeout = timeout
        self.namespace = namespace
        self.verbose = verbose
        self.hostkey_verify = hostkey_verify
        self.conn = None

    # ── Connection ────────────────────────────

    def connect(self):
        """Open a NETCONF session to the OLT."""
        self.log(f"Connecting to {self.host}:{self.port} via NETCONF...")
        try:
            self.conn = manager.connect(
                host=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                timeout=self.timeout,
                hostkey_verify=self.hostkey_verify,
                device_params={"name": "default"},
                look_for_keys=False,
                allow_agent=False,
            )
            self.log(f"Connected. Session ID: {self.conn.session_id}")
        except AuthenticationError:
            print(f"[ERROR] Authentication failed for {self.username}@{self.host}")
            sys.exit(1)
        except SSHError as e:
            print(f"[ERROR] SSH/NETCONF transport error: {e}")
            sys.exit(1)
        except Exception as e:
            print(f"[ERROR] Connection failed: {e}")
            sys.exit(1)

    def disconnect(self):
        """Close the NETCONF session."""
        if self.conn and self.conn.connected:
            self.conn.close_session()
            self.log("Disconnected.")

    # ── Capabilities ──────────────────────────

    def get_capabilities(self):
        """Return the server's advertised NETCONF capabilities."""
        if not self.conn:
            return []
        return sorted(self.conn.server_capabilities)

    # ── Core NETCONF Operations ───────────────

    def get_operational(self, subtree_filter=None):
        """
        NETCONF <get> — retrieve operational state data.
        subtree_filter: XML string for subtree filtering (or None for everything).
        Returns lxml Element.
        """
        try:
            if subtree_filter:
                xml_filter = subtree_filter.format(ns=self.namespace)
                result = self.conn.get(filter=("subtree", xml_filter))
            else:
                result = self.conn.get()
            return result.data_ele
        except TimeoutExpiredError:
            print("[ERROR] NETCONF request timed out.")
            return None
        except Exception as e:
            print(f"[ERROR] NETCONF <get> failed: {e}")
            return None

    def get_config(self, source="running", subtree_filter=None):
        """
        NETCONF <get-config> — retrieve configuration data.
        source: 'running', 'candidate', or 'startup'
        subtree_filter: XML string for subtree filtering (or None for full config).
        Returns lxml Element.
        """
        try:
            if subtree_filter:
                xml_filter = subtree_filter.format(ns=self.namespace)
                result = self.conn.get_config(
                    source=source,
                    filter=("subtree", xml_filter),
                )
            else:
                result = self.conn.get_config(source=source)
            return result.data_ele
        except TimeoutExpiredError:
            print("[ERROR] NETCONF get-config timed out. Try increasing --timeout.")
            return None
        except Exception as e:
            print(f"[ERROR] NETCONF <get-config> failed: {e}")
            return None

    def dispatch_rpc(self, rpc_xml):
        """
        Send a raw NETCONF RPC (XML string) and return the response.
        Useful for custom or vendor-specific operations.
        """
        try:
            rpc_element = etree.fromstring(rpc_xml.encode("utf-8"))
            result = self.conn.dispatch(rpc_element)
            return result.xml
        except Exception as e:
            print(f"[ERROR] RPC dispatch failed: {e}")
            return None

    # ── Telemetry Helpers ─────────────────────

    def get_telemetry(self, categories=None):
        """
        Retrieve operational telemetry for the given categories.
        Returns dict of {category: {"description": ..., "xml": ...}}
        """
        if not categories:
            categories = list(TELEMETRY_FILTERS.keys())

        results = {}
        for cat in categories:
            if cat not in TELEMETRY_FILTERS:
                print(f"[WARN] Unknown telemetry category: {cat}")
                continue

            entry = TELEMETRY_FILTERS[cat]
            self.log(f"Fetching telemetry: {cat}")
            data = self.get_operational(entry["filter"])
            xml_str = self._element_to_string(data) if data is not None else "(no data)"
            results[cat] = {
                "description": entry["description"],
                "xml": xml_str,
            }

        return results

    def get_ont_telemetry(self, shelf=1, slot=None, port=None, ont_id=None):
        """
        Retrieve telemetry for a specific ONT using targeted subtree filters.
        Builds a scoped filter for the given shelf/slot/port/ont-id.
        """
        # Build a targeted filter with the ONT addressing keys
        inner = ""
        if slot is not None:
            inner += f"<shelf-id>{shelf}</shelf-id>"
            inner += f"<slot-id>{slot}</slot-id>"
        if port is not None:
            inner += f"<pon-id>{port}</pon-id>"
        if ont_id is not None:
            inner += f"<ont-id>{ont_id}</ont-id>"

        filters = {
            "optics": f"""
                <equipment xmlns="{{ns}}">
                    <ont>
                        <optics>
                            {inner}
                        </optics>
                    </ont>
                </equipment>
            """,
            "status": f"""
                <equipment xmlns="{{ns}}">
                    <ont>
                        <status>
                            {inner}
                        </status>
                    </ont>
                </equipment>
            """,
            "operational-data": f"""
                <equipment xmlns="{{ns}}">
                    <ont>
                        <operational-data>
                            {inner}
                        </operational-data>
                    </ont>
                </equipment>
            """,
            "interface": f"""
                <equipment xmlns="{{ns}}">
                    <ont>
                        <interface>
                            {inner}
                        </interface>
                    </ont>
                </equipment>
            """,
            "sw-version": f"""
                <equipment xmlns="{{ns}}">
                    <ont>
                        <sw-version>
                            {inner}
                        </sw-version>
                    </ont>
                </equipment>
            """,
        }

        results = {}
        for name, filt in filters.items():
            self.log(f"Fetching ONT {name}...")
            data = self.get_operational(filt)
            results[name] = self._element_to_string(data) if data is not None else "(no data)"

        return results

    # ── Config Helpers ────────────────────────

    def get_config_section(self, section="running"):
        """
        Retrieve a configuration section.
        Returns dict with description and XML string.
        """
        if section not in CONFIG_FILTERS:
            print(f"[WARN] Unknown config section: {section}")
            return {}

        entry = CONFIG_FILTERS[section]
        self.log(f"Fetching config: {section}")
        data = self.get_config(source="running", subtree_filter=entry["filter"])
        xml_str = self._element_to_string(data) if data is not None else "(no data)"
        return {
            "description": entry["description"],
            "xml": xml_str,
        }

    # ── Utilities ─────────────────────────────

    @staticmethod
    def _element_to_string(element):
        """Convert an lxml Element to a pretty-printed XML string."""
        if element is None:
            return ""
        try:
            return etree.tostring(element, pretty_print=True, encoding="unicode")
        except Exception:
            return str(element)

    @staticmethod
    def xml_to_dict(element):
        """
        Simple recursive conversion of an lxml Element tree to a dict.
        Useful for JSON export. Strips namespaces from tag names.
        """
        def _strip_ns(tag):
            if "}" in tag:
                return tag.split("}", 1)[1]
            return tag

        def _elem_to_dict(elem):
            result = {}
            # Attributes
            if elem.attrib:
                result["@attributes"] = dict(elem.attrib)
            # Children
            children = list(elem)
            if children:
                child_dict = {}
                for child in children:
                    tag = _strip_ns(child.tag)
                    child_val = _elem_to_dict(child)
                    if tag in child_dict:
                        # Convert to list for repeated elements
                        if not isinstance(child_dict[tag], list):
                            child_dict[tag] = [child_dict[tag]]
                        child_dict[tag].append(child_val)
                    else:
                        child_dict[tag] = child_val
                result.update(child_dict)
            elif elem.text and elem.text.strip():
                return elem.text.strip()
            return result if result else None

        return {_strip_ns(element.tag): _elem_to_dict(element)}

    def log(self, msg):
        if self.verbose:
            ts = datetime.now().strftime("%H:%M:%S")
            print(f"[{ts}] {msg}")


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
        xml = data.get("xml", "")
        lines.append(xml if xml else "(no data)")
    else:
        lines.append(str(data))
    lines.append("")
    return "\n".join(lines)


def save_output(content, filepath):
    """Save output string to a file."""
    with open(filepath, "w") as f:
        f.write(content)
    print(f"[OK] Saved to {filepath}")


def save_json(data, filepath):
    """Save a dict as pretty-printed JSON."""
    with open(filepath, "w") as f:
        json.dump(data, f, indent=2, default=str)
    print(f"[OK] JSON saved to {filepath}")


# ──────────────────────────────────────────────
# CLI Sub-command Handlers
# ──────────────────────────────────────────────

def cmd_capabilities(args, client):
    """List the NETCONF server capabilities."""
    client.connect()
    caps = client.get_capabilities()
    client.disconnect()

    print(f"\n📋  NETCONF Server Capabilities — {client.host}")
    print(f"    Total: {len(caps)}\n")
    for cap in caps:
        print(f"  {cap}")
    print()

    if args.output:
        save_output("\n".join(caps), args.output)


def cmd_telemetry(args, client):
    """Retrieve telemetry via NETCONF <get>."""
    categories = []
    if args.all:
        categories = list(TELEMETRY_FILTERS.keys())
    else:
        for cat in TELEMETRY_FILTERS:
            flag = cat.replace("-", "_")
            if getattr(args, flag, False):
                categories.append(cat)

    if not categories:
        print("No telemetry category selected. Use --all or pick specific flags.")
        print("Available: " + ", ".join(f"--{c}" for c in TELEMETRY_FILTERS))
        return

    print(f"\n📡  Retrieving telemetry via NETCONF: {', '.join(categories)}\n")

    client.connect()
    results = client.get_telemetry(categories)
    client.disconnect()

    full_output = f"Nokia LightSpan MF — NETCONF Telemetry — {client.host}\n"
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
            "protocol": "NETCONF",
            "telemetry": {},
        }
        for cat, data in results.items():
            json_data["telemetry"][cat] = {
                "description": data["description"],
                "xml": data["xml"],
            }
        save_json(json_data, args.json)


def cmd_ont(args, client):
    """Query a specific ONT via NETCONF."""
    print(f"\n🔍  Querying ONT via NETCONF: shelf={args.shelf} slot={args.slot} "
          f"port={args.port} ont={args.ont_id}\n")

    client.connect()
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

    for name, xml_str in results.items():
        full_output += f"--- [ {name} ] ---\n"
        full_output += (xml_str if xml_str else "(no data)") + "\n\n"

    print(full_output)

    if args.output:
        save_output(full_output, args.output)


def cmd_config(args, client):
    """Pull running configuration via NETCONF <get-config>."""
    section = args.section

    print(f"\n📋  Pulling configuration via NETCONF: {section}\n")

    client.connect()
    result = client.get_config_section(section)
    client.disconnect()

    full_output = f"Nokia LightSpan MF — NETCONF Config — {client.host}\n"
    full_output += f"Section: {section}\n"
    full_output += f"Collected: {datetime.now().isoformat()}\n\n"
    full_output += format_section(section.upper(), result)

    print(full_output)

    if args.output:
        save_output(full_output, args.output)


def cmd_health(args, client):
    """Quick health check via NETCONF."""
    categories = ["cpu", "temperature", "alarms", "inventory"]

    print(f"\n🩺  Running health check via NETCONF on {client.host}\n")

    client.connect()
    results = client.get_telemetry(categories)
    client.disconnect()

    full_output = f"Nokia LightSpan MF — NETCONF Health Check — {client.host}\n"
    full_output += f"Collected: {datetime.now().isoformat()}\n\n"
    for cat, data in results.items():
        full_output += format_section(cat.upper(), data)

    print(full_output)

    if args.output:
        save_output(full_output, args.output)


def cmd_rpc(args, client):
    """Send a raw NETCONF RPC from a file or inline XML."""
    if args.file:
        with open(args.file, "r") as f:
            rpc_xml = f.read()
    elif args.xml:
        rpc_xml = args.xml
    else:
        print("[ERROR] Provide --file or --xml with the RPC payload.")
        return

    print(f"\n🔧  Sending raw RPC to {client.host}\n")

    client.connect()
    response = client.dispatch_rpc(rpc_xml)
    client.disconnect()

    if response:
        # Pretty-print the XML response
        try:
            parsed = etree.fromstring(response.encode("utf-8") if isinstance(response, str) else response)
            pretty = etree.tostring(parsed, pretty_print=True, encoding="unicode")
            print(pretty)
            if args.output:
                save_output(pretty, args.output)
        except Exception:
            print(response)
            if args.output:
                save_output(response, args.output)


def cmd_interactive(args, client):
    """Interactive NETCONF session — type subtree filter XML, get results."""
    client.connect()

    print(f"\n🔧  Interactive NETCONF session to {client.host}")
    print("    Enter subtree filter XML (single-line or paste multi-line, end with blank line).")
    print("    Special commands: 'get-config' (full config), 'caps', 'quit'\n")

    session_log = []

    try:
        while True:
            try:
                cmd = input("netconf> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break

            if cmd.lower() in ("quit", "exit", "q"):
                break
            if cmd.lower() == "caps":
                for cap in client.get_capabilities():
                    print(f"  {cap}")
                continue
            if cmd.lower() == "get-config":
                data = client.get_config()
                xml_str = client._element_to_string(data)
                print(xml_str)
                session_log.append({"command": "get-config (full)", "output": xml_str})
                continue
            if not cmd:
                continue

            # Allow multi-line XML input: keep reading until blank line
            if cmd.startswith("<"):
                lines = [cmd]
                while True:
                    line = input("... ").rstrip()
                    if not line:
                        break
                    lines.append(line)
                filter_xml = "\n".join(lines)
            else:
                filter_xml = cmd

            data = client.get_operational(filter_xml)
            xml_str = client._element_to_string(data) if data is not None else "(no data)"
            print(xml_str)
            session_log.append({"command": filter_xml, "output": xml_str})

    finally:
        client.disconnect()

    if args.output and session_log:
        content = f"NETCONF Interactive Session — {client.host}\n"
        content += f"Date: {datetime.now().isoformat()}\n\n"
        for entry in session_log:
            content += f">>> FILTER:\n{entry['command']}\n\n"
            content += f">>> RESPONSE:\n{entry['output']}\n\n"
            content += "-" * 72 + "\n\n"
        save_output(content, args.output)


# ──────────────────────────────────────────────
# Argument Parser
# ──────────────────────────────────────────────

def build_parser():
    parser = argparse.ArgumentParser(
        prog="nokia_olt_client",
        description="Nokia LightSpan MF OLT — NETCONF CLI Client",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -H 10.0.0.1 -u isadmin -p secret capabilities
  %(prog)s -H 10.0.0.1 -u isadmin -p secret config
  %(prog)s -H 10.0.0.1 -u isadmin -p secret config --section equipment -o equip.xml
  %(prog)s -H 10.0.0.1 -u isadmin -p secret telemetry --all
  %(prog)s -H 10.0.0.1 -u isadmin -p secret telemetry --optics --alarms
  %(prog)s -H 10.0.0.1 -u isadmin -p secret telemetry --all --json data.json
  %(prog)s -H 10.0.0.1 -u isadmin -p secret ont --slot 1 --port 1 --ont-id 5
  %(prog)s -H 10.0.0.1 -u isadmin -p secret health
  %(prog)s -H 10.0.0.1 -u isadmin -p secret rpc --file custom_rpc.xml
  %(prog)s -H 10.0.0.1 -u isadmin -p secret interactive
        """,
    )

    # ── Connection Arguments ──────────────────
    conn = parser.add_argument_group("Connection")
    conn.add_argument("--host", "-H", default=DEFAULT_HOST,
                       help=f"OLT IP address or hostname (default: {DEFAULT_HOST})")
    conn.add_argument("--port", "-P", type=int, default=DEFAULT_PORT,
                       help=f"NETCONF port (default: {DEFAULT_PORT})")
    conn.add_argument("--username", "-u", default=DEFAULT_USER,
                       help=f"Username (default: {DEFAULT_USER})")
    conn.add_argument("--password", "-p", default=DEFAULT_PASS,
                       help=f"Password (default: {DEFAULT_PASS})")
    conn.add_argument("--timeout", "-t", type=int, default=DEFAULT_TIMEOUT,
                       help=f"NETCONF timeout in seconds (default: {DEFAULT_TIMEOUT})")
    conn.add_argument("--namespace", default=NOKIA_NS,
                       help="Override the YANG namespace URI")
    conn.add_argument("--hostkey-verify", action="store_true",
                       help="Enable SSH host key verification (disabled by default)")
    conn.add_argument("--verbose", "-v", action="store_true",
                       help="Enable verbose/debug logging")

    # ── Subcommands ───────────────────────────
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # --- capabilities ---
    p_caps = subparsers.add_parser(
        "capabilities", aliases=["caps"],
        help="List NETCONF server capabilities and YANG modules",
    )
    p_caps.add_argument("--output", "-o", metavar="FILE",
                         help="Save capabilities list to file")

    # --- telemetry ---
    p_telem = subparsers.add_parser(
        "telemetry", aliases=["telem", "tel"],
        help="Retrieve operational telemetry via NETCONF <get>",
    )
    p_telem.add_argument("--all", "-a", action="store_true",
                          help="Retrieve ALL telemetry categories")
    for cat, info in TELEMETRY_FILTERS.items():
        p_telem.add_argument(f"--{cat}", action="store_true",
                              help=info["description"])
    p_telem.add_argument("--output", "-o", metavar="FILE",
                          help="Save XML output to file")
    p_telem.add_argument("--json", "-j", metavar="FILE",
                          help="Save output as JSON")

    # --- ont ---
    p_ont = subparsers.add_parser(
        "ont",
        help="Query a specific ONT by shelf/slot/port/ont-id",
    )
    p_ont.add_argument("--shelf", type=int, default=1,
                        help="Shelf number (default: 1)")
    p_ont.add_argument("--slot", type=int, required=True,
                        help="Slot number")
    p_ont.add_argument("--port", type=int, required=True,
                        help="PON port number")
    p_ont.add_argument("--ont-id", type=int, default=None,
                        help="ONT ID (omit to query all ONTs on port)")
    p_ont.add_argument("--output", "-o", metavar="FILE",
                        help="Save output to file")

    # --- config ---
    p_config = subparsers.add_parser(
        "config", aliases=["cfg"],
        help="Pull configuration via NETCONF <get-config>",
    )
    p_config.add_argument("--section", "-s", default="running",
                           choices=list(CONFIG_FILTERS.keys()),
                           help="Config section (default: running)")
    p_config.add_argument("--output", "-o", metavar="FILE",
                           help="Save config to file")

    # --- health ---
    p_health = subparsers.add_parser(
        "health", aliases=["hc"],
        help="Quick health check (CPU, temp, alarms, inventory)",
    )
    p_health.add_argument("--output", "-o", metavar="FILE",
                           help="Save output to file")

    # --- rpc ---
    p_rpc = subparsers.add_parser(
        "rpc",
        help="Send a raw NETCONF RPC",
    )
    p_rpc.add_argument("--file", "-f", metavar="FILE",
                        help="Read RPC XML from a file")
    p_rpc.add_argument("--xml", "-x", metavar="XML",
                        help="Inline RPC XML string")
    p_rpc.add_argument("--output", "-o", metavar="FILE",
                        help="Save response to file")

    # --- interactive ---
    p_inter = subparsers.add_parser(
        "interactive", aliases=["shell"],
        help="Interactive NETCONF session",
    )
    p_inter.add_argument("--output", "-o", metavar="FILE",
                          help="Save session log to file")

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
        print("\n📡  Telemetry Categories (NETCONF <get>):")
        print("-" * 72)
        for cat, info in TELEMETRY_FILTERS.items():
            print(f"  --{cat:20s}  {info['description']}")
        print(f"\n📋  Config Sections (NETCONF <get-config> --section <name>):")
        print("-" * 72)
        for sec, info in CONFIG_FILTERS.items():
            filt = "full (no filter)" if info["filter"] is None else "subtree filter"
            print(f"  {sec:20s}  {info['description']}  [{filt}]")
        print()
        return

    # Build the client
    client = NokiaLightSpanNetconf(
        host=args.host,
        port=args.port,
        username=args.username,
        password=args.password,
        timeout=args.timeout,
        namespace=getattr(args, "namespace", NOKIA_NS),
        verbose=args.verbose,
        hostkey_verify=getattr(args, "hostkey_verify", False),
    )

    # Dispatch
    dispatch = {
        "capabilities": cmd_capabilities, "caps": cmd_capabilities,
        "telemetry": cmd_telemetry, "telem": cmd_telemetry, "tel": cmd_telemetry,
        "ont": cmd_ont,
        "config": cmd_config, "cfg": cmd_config,
        "health": cmd_health, "hc": cmd_health,
        "rpc": cmd_rpc,
        "interactive": cmd_interactive, "shell": cmd_interactive,
    }

    handler = dispatch.get(args.command)
    if handler:
        handler(args, client)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
