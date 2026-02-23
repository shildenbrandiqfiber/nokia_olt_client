#!/usr/bin/env python3
"""
Nokia LightSpan MF OLT — NETCONF/YANG Client
================================================
A command-line NETCONF client for Nokia LightSpan MF OLTs that fully
leverages YANG data models as documented in Nokia SR OS NETCONF specs.

Capabilities:
  - Schema discovery via <get-schema> (RFC 6022) — download YANG models
  - YANG library enumeration (RFC 8525) — list all modules on device
  - Operational state via <get> with Nokia state namespace
  - Config retrieval via <get-config> with Nokia conf namespace
  - NMDA <get-data> for operational/intended/running datastores
  - Nokia proprietary <format> extension (xml / json / md-cli)
  - Candidate datastore workflow: lock → edit-config → commit → unlock
  - Subtree filtering with proper Nokia YANG namespaces
  - Telemetry and ONT-level queries
  - Raw RPC dispatch

Requirements:
    pip install ncclient lxml

Usage:
    python nokia_olt_client.py -H 10.0.0.1 -u admin -p secret schemas --list
    python nokia_olt_client.py -H 10.0.0.1 -u admin -p secret schemas --download nokia-conf
    python nokia_olt_client.py -H 10.0.0.1 -u admin -p secret config --format json
    python nokia_olt_client.py -H 10.0.0.1 -u admin -p secret state --path system
    python nokia_olt_client.py -H 10.0.0.1 -u admin -p secret telemetry --all
    python nokia_olt_client.py -H 10.0.0.1 -u admin -p secret ont --slot 1 --port 1 --ont-id 5
    python nokia_olt_client.py -H 10.0.0.1 -u admin -p secret health
    python nokia_olt_client.py -H 10.0.0.1 -u admin -p secret capabilities
    python nokia_olt_client.py -H 10.0.0.1 -u admin -p secret interactive
"""

import argparse
import sys
import json
import os
import re
import logging
import traceback
from datetime import datetime

try:
    from ncclient import manager
    from ncclient.transport.errors import AuthenticationError, SSHError
    from ncclient.operations.errors import TimeoutExpiredError
    from ncclient.xml_ import to_ele
except ImportError:
    print("Error: ncclient is required. Install with: pip install ncclient")
    sys.exit(1)

try:
    from lxml import etree
except ImportError:
    print("Error: lxml is required. Install with: pip install lxml")
    sys.exit(1)

try:
    import paramiko
    from paramiko.transport import Transport
except ImportError:
    paramiko = None

# ──────────────────────────────────────────────
# Legacy SSH algorithms Nokia devices may require
# ──────────────────────────────────────────────
LEGACY_KEX = [
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group1-sha1",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
]
LEGACY_CIPHERS = [
    "aes128-ctr", "aes192-ctr", "aes256-ctr",
    "aes128-cbc", "aes192-cbc", "aes256-cbc",
    "3des-cbc",
]
LEGACY_HMACS = [
    "hmac-sha2-256", "hmac-sha2-512",
    "hmac-sha1", "hmac-sha1-96",
    "hmac-md5",
]
LEGACY_HOST_KEYS = [
    "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512",
    "ssh-dss", "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "ssh-ed25519",
]


# ──────────────────────────────────────────────
# Defaults
# ──────────────────────────────────────────────
DEFAULT_HOST = "192.168.1.1"
DEFAULT_PORT = 830
DEFAULT_USER = "isadmin"
DEFAULT_PASS = "ANS#150"
DEFAULT_TIMEOUT = 120

# ──────────────────────────────────────────────
# Nokia LightSpan MF YANG Namespaces
# ──────────────────────────────────────────────
# The LightSpan MF platform runs Tail-f ConfD (not Nokia SR OS).
# The actual YANG namespaces vary by firmware version and will be
# auto-discovered from server capabilities on first connect.
#
# These are common defaults; use the 'capabilities' command to find
# the real namespaces on your device, then override with --conf-ns
# and --state-ns if needed.
# ──────────────────────────────────────────────
NOKIA_CONF_NS = "urn:nokia.com:sros:ns:yang:sr:conf"
NOKIA_STATE_NS = "urn:nokia.com:sros:ns:yang:sr:state"
NOKIA_BOF_NS = "urn:nokia.com:sros:ns:yang:sr:bof-conf"
NOKIA_ATTR_NS = "urn:nokia.com:sros:ns:yang:sr:attributes"

# ConfD-based LightSpan devices may use these instead:
CONFD_ACTIONS_NS = "http://tail-f.com/ns/netconf/actions/1.0"
CONFD_TRANSACTIONS_NS = "http://tail-f.com/ns/netconf/transactions/1.0"

# Standard NETCONF / IETF namespaces
NC_BASE_NS = "urn:ietf:params:xml:ns:netconf:base:1.0"
YANG_NS = "urn:ietf:params:xml:ns:yang:1"
NC_MONITORING_NS = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"
NMDA_NS = "urn:ietf:params:xml:ns:yang:ietf-netconf-nmda"
DATASTORES_NS = "urn:ietf:params:xml:ns:yang:ietf-datastores"

NSMAP = {
    "nc": NC_BASE_NS,
    "nokia-conf": NOKIA_CONF_NS,
    "nokia-state": NOKIA_STATE_NS,
    "nokia-bof": NOKIA_BOF_NS,
    "nokia-attr": NOKIA_ATTR_NS,
    "ncm": NC_MONITORING_NS,
    "nmda": NMDA_NS,
    "ds": DATASTORES_NS,
}


# ──────────────────────────────────────────────
# Telemetry Filters (using Nokia state namespace)
# ──────────────────────────────────────────────
# <get> with nokia-state namespace retrieves operational data
# Adjust paths to match your LightSpan firmware's YANG tree
# ──────────────────────────────────────────────

TELEMETRY_FILTERS = {
    "optics": {
        "description": "ONT optical signal levels (Rx/Tx power)",
        "filter": """
            <state xmlns="{state_ns}">
                <equipment>
                    <ont>
                        <optics/>
                    </ont>
                </equipment>
            </state>
        """,
    },
    "ont-status": {
        "description": "ONT registration and operational status",
        "filter": """
            <state xmlns="{state_ns}">
                <equipment>
                    <ont>
                        <status/>
                    </ont>
                </equipment>
            </state>
        """,
    },
    "ont-operational": {
        "description": "ONT operational data (uptime, distance, version)",
        "filter": """
            <state xmlns="{state_ns}">
                <equipment>
                    <ont>
                        <operational-data/>
                    </ont>
                </equipment>
            </state>
        """,
    },
    "ont-interface": {
        "description": "ONT UNI port and interface state",
        "filter": """
            <state xmlns="{state_ns}">
                <equipment>
                    <ont>
                        <interface/>
                    </ont>
                </equipment>
            </state>
        """,
    },
    "pon": {
        "description": "PON link state and statistics",
        "filter": """
            <state xmlns="{state_ns}">
                <equipment>
                    <pon-link/>
                </equipment>
            </state>
        """,
    },
    "alarms": {
        "description": "Active alarms",
        "filter": """
            <state xmlns="{state_ns}">
                <alarm>
                    <current/>
                </alarm>
            </state>
        """,
    },
    "alarm-log": {
        "description": "Historical alarm log",
        "filter": """
            <state xmlns="{state_ns}">
                <alarm>
                    <log/>
                </alarm>
            </state>
        """,
    },
    "inventory": {
        "description": "Shelf, slot, card, SFP inventory",
        "filter": """
            <state xmlns="{state_ns}">
                <equipment>
                    <shelf/>
                    <slot/>
                    <sfp/>
                </equipment>
            </state>
        """,
    },
    "temperature": {
        "description": "Hardware temperature and diagnostics",
        "filter": """
            <state xmlns="{state_ns}">
                <equipment>
                    <temperature/>
                    <diagnostics>
                        <hw/>
                    </diagnostics>
                </equipment>
            </state>
        """,
    },
    "cpu": {
        "description": "CPU and memory utilization",
        "filter": """
            <state xmlns="{state_ns}">
                <equipment>
                    <diagnostics>
                        <sw/>
                    </diagnostics>
                </equipment>
            </state>
        """,
    },
    "vlan": {
        "description": "VLAN and bridge port FDB state",
        "filter": """
            <state xmlns="{state_ns}">
                <vlan>
                    <residential-bridge/>
                    <bridge-port-fdb/>
                </vlan>
            </state>
        """,
    },
    "ont-perf": {
        "description": "ONT performance monitoring counters",
        "filter": """
            <state xmlns="{state_ns}">
                <equipment>
                    <ont>
                        <pm-data/>
                    </ont>
                </equipment>
            </state>
        """,
    },
    "pon-perf": {
        "description": "PON link performance monitoring counters",
        "filter": """
            <state xmlns="{state_ns}">
                <equipment>
                    <pon-link>
                        <pm-data/>
                    </pon-link>
                </equipment>
            </state>
        """,
    },
    "service": {
        "description": "Service port bindings on ONTs",
        "filter": """
            <state xmlns="{state_ns}">
                <service>
                    <port-using>
                        <ont/>
                    </port-using>
                </service>
            </state>
        """,
    },
    "interface": {
        "description": "Interface port operational state",
        "filter": """
            <state xmlns="{state_ns}">
                <interface>
                    <port/>
                </interface>
            </state>
        """,
    },
    "system": {
        "description": "System-level operational state",
        "filter": """
            <state xmlns="{state_ns}">
                <system/>
            </state>
        """,
    },
}

# ──────────────────────────────────────────────
# Configuration Filters (using Nokia conf namespace)
# ──────────────────────────────────────────────
# <get-config source="running"> with nokia-conf namespace

CONFIG_FILTERS = {
    "running": {
        "description": "Full running configuration",
        "filter": None,
    },
    "equipment": {
        "description": "Equipment/hardware configuration",
        "filter": """
            <configure xmlns="{conf_ns}">
                <equipment/>
            </configure>
        """,
    },
    "qos": {
        "description": "QoS policies and profiles",
        "filter": """
            <configure xmlns="{conf_ns}">
                <qos/>
            </configure>
        """,
    },
    "bridge": {
        "description": "Bridge and VLAN configuration",
        "filter": """
            <configure xmlns="{conf_ns}">
                <bridge/>
            </configure>
        """,
    },
    "interface": {
        "description": "Interface and port configuration",
        "filter": """
            <configure xmlns="{conf_ns}">
                <interface/>
            </configure>
        """,
    },
    "system": {
        "description": "System-level settings (hostname, NTP, SNMP)",
        "filter": """
            <configure xmlns="{conf_ns}">
                <system/>
            </configure>
        """,
    },
    "service": {
        "description": "Service configuration",
        "filter": """
            <configure xmlns="{conf_ns}">
                <service/>
            </configure>
        """,
    },
    "router": {
        "description": "Router/routing configuration",
        "filter": """
            <configure xmlns="{conf_ns}">
                <router/>
            </configure>
        """,
    },
}


# ══════════════════════════════════════════════
# Client Class
# ══════════════════════════════════════════════

class NokiaNetconfYANGClient:
    """
    NETCONF/YANG client for Nokia LightSpan MF OLTs.

    Leverages Nokia SR OS YANG model conventions:
      - urn:nokia.com:sros:ns:yang:sr:conf  (configuration)
      - urn:nokia.com:sros:ns:yang:sr:state (operational state)
      - <get-schema> for YANG module download
      - <format> extension for json/md-cli output
      - <get-data> for NMDA datastores
    """

    def __init__(self, host, port, username, password, timeout=DEFAULT_TIMEOUT,
                 conf_ns=NOKIA_CONF_NS, state_ns=NOKIA_STATE_NS,
                 verbose=False, debug=False, hostkey_verify=False,
                 ssh_legacy=False):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.timeout = timeout
        self.conf_ns = conf_ns
        self.state_ns = state_ns
        self.verbose = verbose
        self.debug = debug
        self.hostkey_verify = hostkey_verify
        self.ssh_legacy = ssh_legacy
        self.conn = None

        # Enable debug logging for paramiko/ncclient if requested
        if self.debug:
            logging.basicConfig(level=logging.DEBUG)
            for logger_name in ["ncclient", "paramiko", "paramiko.transport"]:
                logging.getLogger(logger_name).setLevel(logging.DEBUG)

    # ── Connection ────────────────────────────

    def connect(self):
        self.log(f"Connecting to {self.host}:{self.port} via NETCONF...")
        self.log(f"  Username: {self.username}")
        self.log(f"  Timeout: {self.timeout}s")
        self.log(f"  SSH legacy mode: {self.ssh_legacy}")

        # Enable legacy SSH algorithms in paramiko if requested
        if self.ssh_legacy and paramiko:
            self._enable_legacy_ssh()

        try:
            connect_kwargs = dict(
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

            # Some ncclient versions accept these directly
            if self.ssh_legacy:
                connect_kwargs["ssh_config"] = None

            self.conn = manager.connect(**connect_kwargs)
            self.log(f"Connected. Session ID: {self.conn.session_id}")

            # Auto-discover YANG namespaces from server capabilities
            self._discover_namespaces()

        except AuthenticationError as e:
            print(f"[ERROR] Authentication failed for {self.username}@{self.host}:{self.port}")
            print(f"  Detail: {e}")
            print(f"\n  Verify username/password and that the user has NETCONF access.")
            sys.exit(1)

        except SSHError as e:
            print(f"[ERROR] SSH/NETCONF transport error connecting to {self.host}:{self.port}")
            print(f"  Detail: {e}")
            self._print_ssh_troubleshooting()
            if self.debug:
                traceback.print_exc()
            sys.exit(1)

        except EOFError:
            print(f"[ERROR] Connection to {self.host}:{self.port} dropped (EOF)")
            print(f"\n  SSH authenticated OK but the NETCONF subsystem was rejected.")
            print(f"  This typically means port {self.port} is NOT the NETCONF port.")
            if self.port != 830:
                print(f"\n  👉  Try the default NETCONF port: -P 830")
            print(f"\n  Other things to check:")
            print(f"  • NETCONF may need to be enabled on the OLT")
            print(f"  • The user may need NETCONF access permissions")
            print(f"  • Some LightSpan firmware uses a custom NETCONF port")
            if self.debug:
                traceback.print_exc()
            sys.exit(1)

        except Exception as e:
            err_msg = str(e).strip()
            print(f"[ERROR] Connection failed to {self.host}:{self.port}")
            if err_msg:
                print(f"  Detail: {err_msg}")
            else:
                print(f"  Exception type: {type(e).__name__}")

            # Detect EOF buried inside other exceptions
            if isinstance(e.__cause__, EOFError) or "EOF" in str(e):
                print(f"\n  The NETCONF subsystem was rejected on port {self.port}.")
                if self.port != 830:
                    print(f"  👉  Try the default NETCONF port: -P 830")
            else:
                print(f"  (Possibly SSH algorithm negotiation failure)")

            if hasattr(e, '__cause__') and e.__cause__:
                print(f"  Caused by: {type(e.__cause__).__name__}: {e.__cause__}")

            self._print_ssh_troubleshooting()

            if self.debug:
                traceback.print_exc()

            sys.exit(1)

    def _discover_namespaces(self):
        """
        Auto-discover YANG namespaces from server capabilities.
        ConfD-based LightSpan devices advertise their modules in the
        capability URIs. This overrides the defaults if Nokia-specific
        modules are found.
        """
        if not self.conn:
            return

        caps = list(self.conn.server_capabilities)
        discovered_conf = None
        discovered_state = None

        for cap in caps:
            cap_lower = cap.lower()
            # Look for Nokia conf/state namespaces in capabilities
            if "nokia" in cap_lower and "conf" in cap_lower and not discovered_conf:
                # Extract namespace from capability URI
                ns = cap.split("?")[0] if "?" in cap else cap
                discovered_conf = ns
                self.log(f"Auto-discovered config namespace: {ns}")
            elif "nokia" in cap_lower and "state" in cap_lower and not discovered_state:
                ns = cap.split("?")[0] if "?" in cap else cap
                discovered_state = ns
                self.log(f"Auto-discovered state namespace: {ns}")

        # Only override if we found something and user didn't set custom values
        if discovered_conf and self.conf_ns == NOKIA_CONF_NS:
            self.conf_ns = discovered_conf
            self.log(f"Using discovered config namespace: {self.conf_ns}")
        if discovered_state and self.state_ns == NOKIA_STATE_NS:
            self.state_ns = discovered_state
            self.log(f"Using discovered state namespace: {self.state_ns}")

        # Log what platform we detected
        server_banner = ""
        for cap in caps:
            if "ConfD" in cap or "confd" in cap:
                server_banner = cap
                break
        if server_banner:
            self.log(f"Platform: ConfD-based ({server_banner})")
        else:
            self.log("Platform: Unknown (run 'capabilities' to inspect)")

    @staticmethod
    def _enable_legacy_ssh():
        """
        Patch paramiko Transport to accept legacy SSH algorithms that
        Nokia OLT devices commonly require (older KEX, ciphers, MACs).
        """
        if not paramiko:
            return

        try:
            # Patch the preferred algorithms on the Transport class
            Transport._preferred_kex = tuple(LEGACY_KEX)
            Transport._preferred_ciphers = tuple(LEGACY_CIPHERS)
            Transport._preferred_macs = tuple(LEGACY_HMACS)
            Transport._preferred_keys = tuple(LEGACY_HOST_KEYS)

            # Also try the newer paramiko API if available
            if hasattr(Transport, '_preferred_pubkeys'):
                Transport._preferred_pubkeys = tuple(LEGACY_HOST_KEYS)

        except Exception:
            pass  # If patching fails, proceed anyway

    @staticmethod
    def _print_ssh_troubleshooting():
        """Print troubleshooting tips for SSH connection failures."""
        print(f"\n  Troubleshooting:")
        print(f"  1. Try with --ssh-legacy flag (enables older SSH algorithms)")
        print(f"  2. Try with --debug flag for full SSH negotiation trace")
        print(f"  3. Verify NETCONF is enabled on the OLT:")
        print(f"       configure system management-interface netconf admin-state enable")
        print(f"  4. Verify the port is correct (default NETCONF: 830)")
        print(f"  5. Test basic SSH: ssh -p <port> -o KexAlgorithms=+diffie-hellman-group14-sha1 user@host")
        print(f"  6. Verify the user has 'netconf' access type configured")
        print(f"  7. Check if the OLT requires a specific SSH subsystem")
        print()

    def disconnect(self):
        if self.conn and self.conn.connected:
            self.conn.close_session()
            self.log("Disconnected.")

    # ── Capabilities ──────────────────────────

    def get_capabilities(self):
        return sorted(self.conn.server_capabilities) if self.conn else []

    def has_capability(self, keyword):
        """Check if the server advertises a capability containing `keyword`."""
        return any(keyword in cap for cap in self.get_capabilities())

    # ── YANG Schema Operations (RFC 6022) ─────

    def list_yang_modules(self):
        """
        Retrieve the YANG module list from ietf-netconf-monitoring.
        Returns list of dicts with module info.
        """
        filter_xml = f"""
            <netconf-state xmlns="{NC_MONITORING_NS}">
                <schemas/>
            </netconf-state>
        """
        try:
            result = self.conn.get(filter=("subtree", filter_xml))
            return result.data_ele
        except Exception as e:
            print(f"[ERROR] Failed to list YANG modules: {e}")
            return None

    def get_schema(self, identifier, version=None, fmt="yang"):
        """
        Download a YANG schema from the device using <get-schema>.
        identifier: module name (e.g. 'nokia-conf', 'ietf-interfaces')
        version: optional revision date (e.g. '2022-10-01')
        fmt: 'yang' or 'yin'
        Returns the schema text.
        """
        rpc_inner = f'<identifier>{identifier}</identifier>'
        if version:
            rpc_inner += f'<version>{version}</version>'
        rpc_inner += f'<format>{fmt}</format>'

        rpc_xml = f"""
            <get-schema xmlns="{NC_MONITORING_NS}">
                {rpc_inner}
            </get-schema>
        """
        try:
            result = self.conn.dispatch(to_ele(rpc_xml))
            # Extract the schema text from the response
            root = etree.fromstring(result.xml.encode("utf-8")
                                    if isinstance(result.xml, str) else result.xml)
            # Look for the schema-data or text content
            ns = {"ncm": NC_MONITORING_NS}
            data_elem = root.find(".//ncm:data", ns)
            if data_elem is not None and data_elem.text:
                return data_elem.text
            # Fallback: return full XML
            return self._element_to_string(root)
        except Exception as e:
            print(f"[ERROR] get-schema failed for '{identifier}': {e}")
            return None

    # ── YANG Library (RFC 8525) ───────────────

    def get_yang_library(self):
        """
        Retrieve yang-library state data (RFC 8525).
        Shows supported datastores and module sets.
        """
        filter_xml = """
            <yang-library xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-library"/>
        """
        try:
            result = self.conn.get(filter=("subtree", filter_xml))
            return result.data_ele
        except Exception as e:
            self.log(f"yang-library query failed (may not be supported): {e}")
            return None

    # ── Core NETCONF Operations ───────────────

    def get_operational(self, subtree_filter=None, output_format=None):
        """
        NETCONF <get> — retrieve config + state data.
        subtree_filter: XML string with {conf_ns}/{state_ns} placeholders.
        output_format: None, 'json', or 'md-cli' (Nokia proprietary).
        """
        try:
            if subtree_filter:
                xml_filter = subtree_filter.format(
                    conf_ns=self.conf_ns,
                    state_ns=self.state_ns,
                )
                # If format requested, we need raw RPC
                if output_format and output_format != "xml":
                    return self._get_with_format(xml_filter, output_format)
                result = self.conn.get(filter=("subtree", xml_filter))
            else:
                if output_format and output_format != "xml":
                    return self._get_with_format(None, output_format)
                result = self.conn.get()
            return result.data_ele
        except TimeoutExpiredError:
            print("[ERROR] NETCONF <get> timed out.")
            return None
        except Exception as e:
            print(f"[ERROR] NETCONF <get> failed: {e}")
            return None

    def get_config(self, source="running", subtree_filter=None, output_format=None):
        """
        NETCONF <get-config> — retrieve configuration data.
        source: 'running' or 'candidate'
        output_format: None, 'json', or 'md-cli'
        """
        try:
            if subtree_filter:
                xml_filter = subtree_filter.format(
                    conf_ns=self.conf_ns,
                    state_ns=self.state_ns,
                )
                if output_format and output_format != "xml":
                    return self._get_config_with_format(
                        source, xml_filter, output_format
                    )
                result = self.conn.get_config(
                    source=source,
                    filter=("subtree", xml_filter),
                )
            else:
                if output_format and output_format != "xml":
                    return self._get_config_with_format(
                        source, None, output_format
                    )
                result = self.conn.get_config(source=source)
            return result.data_ele
        except TimeoutExpiredError:
            print("[ERROR] NETCONF <get-config> timed out.")
            return None
        except Exception as e:
            print(f"[ERROR] NETCONF <get-config> failed: {e}")
            return None

    def get_data(self, datastore="running", subtree_filter=None, output_format=None):
        """
        NMDA <get-data> — retrieve data from any datastore
        (running, candidate, intended, operational).
        Requires NMDA support on the device.
        """
        filter_block = ""
        if subtree_filter:
            filled = subtree_filter.format(
                conf_ns=self.conf_ns,
                state_ns=self.state_ns,
            )
            filter_block = f"""
                <subtree-filter xmlns="{NMDA_NS}">
                    {filled}
                </subtree-filter>
            """

        format_block = ""
        if output_format and output_format != "xml":
            format_block = f"<format>{output_format}</format>"

        rpc_xml = f"""
            <get-data xmlns="{NMDA_NS}" xmlns:ds="{DATASTORES_NS}">
                {format_block}
                <datastore>ds:{datastore}</datastore>
                {filter_block}
            </get-data>
        """
        try:
            result = self.conn.dispatch(to_ele(rpc_xml))
            return result.xml
        except Exception as e:
            print(f"[ERROR] <get-data> failed: {e}")
            return None

    # ── Nokia <format> Extension ──────────────
    # Nokia SR OS supports a proprietary <format> element inside
    # <get>, <get-config>, and <get-data> to return json or md-cli.

    def _get_with_format(self, subtree_xml, fmt):
        """Build a raw <get> RPC with Nokia <format> extension."""
        filter_block = ""
        if subtree_xml:
            filter_block = f'<filter type="subtree">{subtree_xml}</filter>'

        rpc_xml = f"""
            <get xmlns="{NC_BASE_NS}">
                <format>{fmt}</format>
                {filter_block}
            </get>
        """
        try:
            result = self.conn.dispatch(to_ele(rpc_xml))
            return result.xml
        except Exception as e:
            print(f"[ERROR] <get> with format={fmt} failed: {e}")
            return None

    def _get_config_with_format(self, source, subtree_xml, fmt):
        """Build a raw <get-config> RPC with Nokia <format> extension."""
        filter_block = ""
        if subtree_xml:
            filter_block = f'<filter type="subtree">{subtree_xml}</filter>'

        rpc_xml = f"""
            <get-config xmlns="{NC_BASE_NS}">
                <format>{fmt}</format>
                <source><{source}/></source>
                {filter_block}
            </get-config>
        """
        try:
            result = self.conn.dispatch(to_ele(rpc_xml))
            return result.xml
        except Exception as e:
            print(f"[ERROR] <get-config> with format={fmt} failed: {e}")
            return None

    # ── Candidate Datastore Workflow ──────────
    # lock → edit-config → commit → unlock

    def lock(self, target="candidate"):
        """Lock a datastore."""
        try:
            self.conn.lock(target=target)
            self.log(f"Locked <{target}> datastore.")
            return True
        except Exception as e:
            print(f"[ERROR] Lock failed: {e}")
            return False

    def unlock(self, target="candidate"):
        """Unlock a datastore."""
        try:
            self.conn.unlock(target=target)
            self.log(f"Unlocked <{target}> datastore.")
            return True
        except Exception as e:
            print(f"[ERROR] Unlock failed: {e}")
            return False

    def edit_config(self, config_xml, target="candidate",
                    default_operation="merge"):
        """
        NETCONF <edit-config> on the candidate datastore.
        config_xml: XML config payload with Nokia conf namespace.
        """
        try:
            filled = config_xml.format(conf_ns=self.conf_ns)
            result = self.conn.edit_config(
                target=target,
                config=filled,
                default_operation=default_operation,
            )
            self.log("edit-config succeeded.")
            return result
        except Exception as e:
            print(f"[ERROR] edit-config failed: {e}")
            return None

    def commit(self, comment=None, confirmed=False, timeout=None):
        """Commit candidate to running."""
        try:
            kwargs = {}
            if confirmed:
                kwargs["confirmed"] = True
                if timeout:
                    kwargs["timeout"] = str(timeout)
            result = self.conn.commit(**kwargs)
            self.log("Commit succeeded.")
            return result
        except Exception as e:
            print(f"[ERROR] Commit failed: {e}")
            return None

    def discard_changes(self):
        """Discard uncommitted candidate changes."""
        try:
            self.conn.discard_changes()
            self.log("Changes discarded.")
        except Exception as e:
            print(f"[ERROR] Discard changes failed: {e}")

    def validate(self, source="candidate"):
        """Validate a datastore."""
        try:
            self.conn.validate(source=source)
            self.log(f"Validation of <{source}> succeeded.")
            return True
        except Exception as e:
            print(f"[ERROR] Validate failed: {e}")
            return False

    # ── Dispatch Raw RPC ──────────────────────

    def dispatch_rpc(self, rpc_xml):
        """Send an arbitrary RPC XML string."""
        try:
            result = self.conn.dispatch(to_ele(rpc_xml))
            return result.xml
        except Exception as e:
            print(f"[ERROR] RPC dispatch failed: {e}")
            return None

    # ── Telemetry Helpers ─────────────────────

    def get_telemetry(self, categories=None, output_format=None):
        if not categories:
            categories = list(TELEMETRY_FILTERS.keys())

        results = {}
        for cat in categories:
            if cat not in TELEMETRY_FILTERS:
                print(f"[WARN] Unknown telemetry category: {cat}")
                continue
            entry = TELEMETRY_FILTERS[cat]
            self.log(f"Fetching telemetry: {cat}")
            data = self.get_operational(entry["filter"], output_format=output_format)
            results[cat] = {
                "description": entry["description"],
                "data": self._format_result(data),
            }
        return results

    def get_ont_telemetry(self, shelf=1, slot=None, port=None, ont_id=None,
                          output_format=None):
        """Query specific ONT by addressing keys in the subtree filter."""
        inner = ""
        if slot is not None:
            inner += f"<shelf-id>{shelf}</shelf-id>"
            inner += f"<slot-id>{slot}</slot-id>"
        if port is not None:
            inner += f"<pon-id>{port}</pon-id>"
        if ont_id is not None:
            inner += f"<ont-id>{ont_id}</ont-id>"

        queries = {
            "optics": f'<state xmlns="{{state_ns}}"><equipment><ont><optics>{inner}</optics></ont></equipment></state>',
            "status": f'<state xmlns="{{state_ns}}"><equipment><ont><status>{inner}</status></ont></equipment></state>',
            "operational-data": f'<state xmlns="{{state_ns}}"><equipment><ont><operational-data>{inner}</operational-data></ont></equipment></state>',
            "interface": f'<state xmlns="{{state_ns}}"><equipment><ont><interface>{inner}</interface></ont></equipment></state>',
            "sw-version": f'<state xmlns="{{state_ns}}"><equipment><ont><sw-version>{inner}</sw-version></ont></equipment></state>',
        }

        results = {}
        for name, filt in queries.items():
            self.log(f"ONT query: {name}")
            data = self.get_operational(filt, output_format=output_format)
            results[name] = self._format_result(data)
        return results

    def get_config_section(self, section="running", output_format=None):
        if section not in CONFIG_FILTERS:
            print(f"[WARN] Unknown config section: {section}")
            return {}
        entry = CONFIG_FILTERS[section]
        self.log(f"Fetching config: {section}")
        data = self.get_config(
            source="running",
            subtree_filter=entry["filter"],
            output_format=output_format,
        )
        return {
            "description": entry["description"],
            "data": self._format_result(data),
        }

    # ── State Path Query ──────────────────────

    def get_state_path(self, path, output_format=None):
        """
        Query an arbitrary path under the Nokia state namespace.
        path: dot-separated or slash-separated, e.g. 'system' or
              'equipment.ont.optics'
        Builds a nested subtree filter automatically.
        """
        parts = re.split(r"[./]", path.strip())
        # Build nested XML
        inner = ""
        for part in reversed(parts):
            if inner:
                inner = f"<{part}>{inner}</{part}>"
            else:
                inner = f"<{part}/>"

        filt = f'<state xmlns="{{state_ns}}">{inner}</state>'
        data = self.get_operational(filt, output_format=output_format)
        return self._format_result(data)

    def get_config_path(self, path, output_format=None):
        """Query an arbitrary path under the Nokia configure namespace."""
        parts = re.split(r"[./]", path.strip())
        inner = ""
        for part in reversed(parts):
            if inner:
                inner = f"<{part}>{inner}</{part}>"
            else:
                inner = f"<{part}/>"

        filt = f'<configure xmlns="{{conf_ns}}">{inner}</configure>'
        data = self.get_config(
            source="running",
            subtree_filter=filt,
            output_format=output_format,
        )
        return self._format_result(data)

    # ── Utilities ─────────────────────────────

    def _format_result(self, data):
        """Convert result to pretty string — handles both Element and raw XML."""
        if data is None:
            return "(no data)"
        if isinstance(data, str):
            # Try to pretty-print if it's XML
            try:
                parsed = etree.fromstring(data.encode("utf-8"))
                return etree.tostring(parsed, pretty_print=True, encoding="unicode")
            except Exception:
                return data
        # lxml Element
        return self._element_to_string(data)

    @staticmethod
    def _element_to_string(element):
        if element is None:
            return ""
        try:
            return etree.tostring(element, pretty_print=True, encoding="unicode")
        except Exception:
            return str(element)

    @staticmethod
    def xml_to_dict(element):
        """Recursive lxml Element → dict (strips namespaces)."""
        def _strip_ns(tag):
            return tag.split("}", 1)[1] if "}" in tag else tag

        def _to_dict(elem):
            result = {}
            if elem.attrib:
                result["@attr"] = dict(elem.attrib)
            children = list(elem)
            if children:
                for child in children:
                    tag = _strip_ns(child.tag)
                    val = _to_dict(child)
                    if tag in result:
                        if not isinstance(result[tag], list):
                            result[tag] = [result[tag]]
                        result[tag].append(val)
                    else:
                        result[tag] = val
            elif elem.text and elem.text.strip():
                return elem.text.strip()
            return result if result else None

        return {_strip_ns(element.tag): _to_dict(element)}

    def log(self, msg):
        if self.verbose:
            ts = datetime.now().strftime("%H:%M:%S")
            print(f"[{ts}] {msg}")


# ══════════════════════════════════════════════
# Output Helpers
# ══════════════════════════════════════════════

def banner(title, host):
    ts = datetime.now().isoformat()
    width = 72
    return (
        f"{'=' * width}\n"
        f"  {title}\n"
        f"  Host: {host}  |  {ts}\n"
        f"{'=' * width}\n"
    )


def save_output(content, filepath):
    with open(filepath, "w") as f:
        f.write(content)
    print(f"[OK] Saved to {filepath}")


def save_json(data, filepath):
    with open(filepath, "w") as f:
        json.dump(data, f, indent=2, default=str)
    print(f"[OK] JSON saved to {filepath}")


# ══════════════════════════════════════════════
# CLI Sub-command Handlers
# ══════════════════════════════════════════════

def cmd_capabilities(args, client):
    client.connect()
    caps = client.get_capabilities()
    client.disconnect()

    output = banner("NETCONF Server Capabilities", client.host)
    output += f"Total: {len(caps)}\n\n"

    # Categorize
    nokia_caps = [c for c in caps if "nokia" in c.lower()]
    ietf_caps = [c for c in caps if "ietf" in c.lower() and "nokia" not in c.lower()]
    other_caps = [c for c in caps if c not in nokia_caps and c not in ietf_caps]

    if nokia_caps:
        output += "── Nokia YANG Modules ──\n"
        for c in nokia_caps:
            output += f"  {c}\n"
        output += "\n"
    if ietf_caps:
        output += "── IETF Capabilities ──\n"
        for c in ietf_caps:
            output += f"  {c}\n"
        output += "\n"
    if other_caps:
        output += "── Other ──\n"
        for c in other_caps:
            output += f"  {c}\n"

    print(output)
    if args.output:
        save_output(output, args.output)


def cmd_schemas(args, client):
    """List or download YANG schemas from the device."""
    client.connect()

    if args.download:
        # Download a specific schema
        module_name = args.download
        version = getattr(args, "revision", None)
        print(f"\n📥  Downloading YANG schema: {module_name}")
        schema_text = client.get_schema(module_name, version=version)
        client.disconnect()

        if schema_text:
            # Save to file
            fname = f"{module_name}.yang"
            if args.output_dir:
                os.makedirs(args.output_dir, exist_ok=True)
                fname = os.path.join(args.output_dir, fname)
            with open(fname, "w") as f:
                f.write(schema_text)
            print(f"[OK] Schema saved to {fname}")
        else:
            print(f"[ERROR] No schema returned for {module_name}")
        return

    # List modules
    print(f"\n📋  YANG Modules on {client.host}\n")
    modules_elem = client.list_yang_modules()

    if modules_elem is not None:
        output = client._element_to_string(modules_elem)
        print(output)
        if args.output:
            save_output(output, args.output)
    else:
        # Fallback: try yang-library
        print("Trying yang-library...")
        yl = client.get_yang_library()
        if yl is not None:
            output = client._element_to_string(yl)
            print(output)
            if args.output:
                save_output(output, args.output)
        else:
            print("No YANG module info available.")

    client.disconnect()


def cmd_telemetry(args, client):
    categories = []
    if args.all:
        categories = list(TELEMETRY_FILTERS.keys())
    else:
        for cat in TELEMETRY_FILTERS:
            flag = cat.replace("-", "_")
            if getattr(args, flag, False):
                categories.append(cat)

    if not categories:
        print("No telemetry category selected. Use --all or specific flags.")
        print("Available: " + ", ".join(f"--{c}" for c in TELEMETRY_FILTERS))
        return

    fmt = getattr(args, "format", None)
    print(f"\n📡  Retrieving telemetry: {', '.join(categories)}")
    if fmt:
        print(f"    Output format: {fmt}")
    print()

    client.connect()
    results = client.get_telemetry(categories, output_format=fmt)
    client.disconnect()

    full_output = banner("NETCONF Telemetry", client.host)
    for cat, info in results.items():
        full_output += f"\n── {cat.upper()} ({info['description']}) ──\n"
        full_output += info["data"] + "\n"

    print(full_output)
    if args.output:
        save_output(full_output, args.output)
    if args.json:
        save_json({
            "host": client.host,
            "timestamp": datetime.now().isoformat(),
            "format": fmt or "xml",
            "telemetry": {
                cat: {"description": info["description"], "data": info["data"]}
                for cat, info in results.items()
            },
        }, args.json)


def cmd_ont(args, client):
    fmt = getattr(args, "format", None)
    print(f"\n🔍  ONT Query: {args.shelf}/{args.slot}/{args.port}"
          + (f"/{args.ont_id}" if args.ont_id else "") + "\n")

    client.connect()
    results = client.get_ont_telemetry(
        shelf=args.shelf, slot=args.slot,
        port=args.port, ont_id=args.ont_id,
        output_format=fmt,
    )
    client.disconnect()

    full_output = banner("ONT Query", client.host)
    for name, data in results.items():
        full_output += f"\n── {name} ──\n{data}\n"

    print(full_output)
    if args.output:
        save_output(full_output, args.output)


def cmd_config(args, client):
    section = args.section
    fmt = getattr(args, "format", None)
    print(f"\n📋  Configuration: {section}" + (f" (format: {fmt})" if fmt else ""))

    client.connect()
    result = client.get_config_section(section, output_format=fmt)
    client.disconnect()

    full_output = banner(f"Config — {section}", client.host)
    full_output += result.get("data", "(no data)") + "\n"

    print(full_output)
    if args.output:
        save_output(full_output, args.output)


def cmd_state(args, client):
    """Query an arbitrary state path."""
    path = args.path
    fmt = getattr(args, "format", None)
    print(f"\n🔎  State query: {path}" + (f" (format: {fmt})" if fmt else ""))

    client.connect()
    data = client.get_state_path(path, output_format=fmt)
    client.disconnect()

    full_output = banner(f"State — {path}", client.host)
    full_output += data + "\n"

    print(full_output)
    if args.output:
        save_output(full_output, args.output)


def cmd_get_data(args, client):
    """NMDA <get-data> for any datastore."""
    ds = args.datastore
    path = args.path
    fmt = getattr(args, "format", None)

    filt = None
    if path:
        parts = re.split(r"[./]", path.strip())
        inner = ""
        for part in reversed(parts):
            inner = f"<{part}>{inner}</{part}>" if inner else f"<{part}/>"
        if ds == "operational":
            filt = f'<state xmlns="{{state_ns}}">{inner}</state>'
        else:
            filt = f'<configure xmlns="{{conf_ns}}">{inner}</configure>'

    print(f"\n📦  <get-data> from {ds}" + (f" path={path}" if path else ""))

    client.connect()
    result = client.get_data(datastore=ds, subtree_filter=filt, output_format=fmt)
    client.disconnect()

    if result:
        output = client._format_result(result)
        print(output)
        if args.output:
            save_output(output, args.output)


def cmd_health(args, client):
    categories = ["cpu", "temperature", "alarms", "inventory", "system"]
    fmt = getattr(args, "format", None)

    print(f"\n🩺  Health check on {client.host}\n")

    client.connect()
    results = client.get_telemetry(categories, output_format=fmt)
    client.disconnect()

    full_output = banner("Health Check", client.host)
    for cat, info in results.items():
        full_output += f"\n── {cat.upper()} ({info['description']}) ──\n"
        full_output += info["data"] + "\n"

    print(full_output)
    if args.output:
        save_output(full_output, args.output)


def cmd_rpc(args, client):
    if args.file:
        with open(args.file, "r") as f:
            rpc_xml = f.read()
    elif args.xml:
        rpc_xml = args.xml
    else:
        print("[ERROR] Provide --file or --xml")
        return

    print(f"\n🔧  Raw RPC to {client.host}\n")
    client.connect()
    response = client.dispatch_rpc(rpc_xml)
    client.disconnect()

    if response:
        output = client._format_result(response)
        print(output)
        if args.output:
            save_output(output, args.output)


def cmd_interactive(args, client):
    client.connect()
    print(f"\n🔧  Interactive NETCONF session to {client.host}")
    print("Commands:")
    print("  get <filter-xml>         — NETCONF <get> with subtree filter")
    print("  get-config <filter-xml>  — NETCONF <get-config>")
    print("  state <path>             — query state path (e.g. 'equipment.ont')")
    print("  conf <path>              — query config path")
    print("  caps                     — show capabilities")
    print("  schemas                  — list YANG modules")
    print("  schema <name>            — download a YANG schema")
    print("  raw <xml>                — dispatch raw RPC")
    print("  quit / exit              — disconnect\n")

    log = []
    try:
        while True:
            try:
                line = input("netconf> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not line:
                continue
            if line.lower() in ("quit", "exit", "q"):
                break

            parts = line.split(None, 1)
            cmd = parts[0].lower()
            arg = parts[1] if len(parts) > 1 else ""

            result = ""
            if cmd == "caps":
                result = "\n".join(client.get_capabilities())
            elif cmd == "schemas":
                data = client.list_yang_modules()
                result = client._element_to_string(data) if data else "(no data)"
            elif cmd == "schema" and arg:
                result = client.get_schema(arg) or "(no schema)"
            elif cmd == "state" and arg:
                result = client.get_state_path(arg)
            elif cmd == "conf" and arg:
                result = client.get_config_path(arg)
            elif cmd == "get" and arg:
                data = client.get_operational(arg)
                result = client._format_result(data)
            elif cmd in ("get-config", "getconfig") and arg:
                data = client.get_config(subtree_filter=arg)
                result = client._format_result(data)
            elif cmd == "raw" and arg:
                result = client._format_result(client.dispatch_rpc(arg))
            else:
                print(f"  Unknown command: {cmd}")
                continue

            print(result)
            log.append({"input": line, "output": result})

    finally:
        client.disconnect()

    if args.output and log:
        content = banner("Interactive Session", client.host)
        for entry in log:
            content += f">>> {entry['input']}\n{entry['output']}\n\n"
        save_output(content, args.output)


def cmd_probe(args, client):
    """
    Test SSH transport connectivity to the OLT WITHOUT starting NETCONF.
    Reports negotiated algorithms, banner, and whether the port is reachable.
    Invaluable for diagnosing connection failures.
    """
    import socket

    host = client.host
    port = client.port
    legacy = client.ssh_legacy

    print(f"\n🔌  Probing {host}:{port}\n")

    # ── Step 1: TCP connectivity ──────────────
    print("  [1/4] TCP connectivity...", end=" ", flush=True)
    try:
        sock = socket.create_connection((host, port), timeout=10)
        print(f"✅  Port {port} is open")
    except socket.timeout:
        print(f"❌  Connection timed out")
        print(f"\n  The host {host}:{port} is not reachable (timeout).")
        print(f"  Check firewall rules, routing, and that the OLT is up.")
        return
    except ConnectionRefusedError:
        print(f"❌  Connection refused")
        print(f"\n  Port {port} is closed. NETCONF may not be enabled or uses a different port.")
        print(f"  Default NETCONF port is 830. Try: -P 830")
        return
    except Exception as e:
        print(f"❌  {e}")
        return

    # ── Step 2: SSH banner ────────────────────
    print("  [2/4] SSH banner...", end=" ", flush=True)
    try:
        sock.settimeout(10)
        ssh_banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
        print(f"✅  {ssh_banner}")
    except Exception as e:
        print(f"⚠️  Could not read banner: {e}")
        ssh_banner = "(unknown)"
    sock.close()

    # ── Step 3: SSH transport negotiation ─────
    print("  [3/4] SSH algorithm negotiation...", end=" ", flush=True)

    if not paramiko:
        print("⚠️  paramiko not available — skipping")
    else:
        if legacy:
            NokiaNetconfYANGClient._enable_legacy_ssh()

        try:
            transport = paramiko.Transport((host, port))
            transport.connect(username=client.username, password=client.password)
            print("✅  SSH authenticated")

            sec_opts = transport.get_security_options()
            print(f"\n  Negotiated algorithms:")
            if hasattr(transport, 'remote_cipher'):
                print(f"    Cipher:    {transport.remote_cipher}")
            if hasattr(transport, 'remote_mac'):
                print(f"    MAC:       {transport.remote_mac}")
            if hasattr(transport, 'host_key_type'):
                print(f"    Host key:  {transport.host_key_type}")

            print(f"\n  Server offered (security options):")
            print(f"    KEX:       {list(sec_opts.kex)}")
            print(f"    Ciphers:   {list(sec_opts.ciphers)}")
            print(f"    MACs:      {list(sec_opts.digests)}")
            print(f"    Host keys: {list(sec_opts.key_types)}")

            transport.close()

        except paramiko.AuthenticationException:
            print("❌  SSH connected but authentication failed")
            print(f"\n  SSH transport works but credentials are wrong.")
            print(f"  Verify username '{client.username}' and password.")
        except paramiko.SSHException as e:
            print(f"❌  SSH negotiation failed: {e}")
            if not legacy:
                print(f"\n  Try again with --ssh-legacy to enable older algorithms.")
            if client.debug:
                traceback.print_exc()
        except Exception as e:
            err = str(e).strip()
            print(f"❌  {type(e).__name__}: {err or '(empty)'}")
            if not legacy:
                print(f"\n  Try again with --ssh-legacy to enable older algorithms.")
            if client.debug:
                traceback.print_exc()

    # ── Step 4: NETCONF session ───────────────
    print(f"\n  [4/4] NETCONF session...", end=" ", flush=True)
    try:
        if legacy:
            NokiaNetconfYANGClient._enable_legacy_ssh()

        conn = manager.connect(
            host=host, port=port,
            username=client.username, password=client.password,
            timeout=30, hostkey_verify=False,
            device_params={"name": "default"},
            look_for_keys=False, allow_agent=False,
        )
        print(f"✅  Session ID: {conn.session_id}")

        caps = sorted(conn.server_capabilities)
        nokia_caps = [c for c in caps if "nokia" in c.lower()]
        ietf_caps = [c for c in caps if "ietf" in c.lower()]
        confd_caps = [c for c in caps if "tail-f" in c.lower() or "confd" in c.lower()]

        print(f"\n  NETCONF capabilities: {len(caps)} total")
        print(f"    Nokia modules:  {len(nokia_caps)}")
        print(f"    IETF modules:   {len(ietf_caps)}")
        if confd_caps:
            print(f"    ConfD modules:  {len(confd_caps)}")

        for check in ["candidate", "confirmed-commit", "validate",
                       "startup", "yang-library", "get-schema",
                       "writable-running"]:
            found = any(check in c for c in caps)
            icon = "✅" if found else "❌"
            print(f"    {icon}  {check}")

        # Show first few Nokia namespaces to help with --conf-ns / --state-ns
        if nokia_caps:
            print(f"\n  Nokia YANG namespaces found:")
            for c in nokia_caps[:10]:
                ns = c.split("?")[0] if "?" in c else c
                print(f"    {ns}")
            if len(nokia_caps) > 10:
                print(f"    ... and {len(nokia_caps) - 10} more")

        conn.close_session()
        print(f"\n  ✅  Connection probe successful — OLT is NETCONF-ready!")

    except EOFError:
        print(f"❌  NETCONF subsystem rejected (EOF)")
        print(f"\n  SSH works on port {port} but the 'netconf' SSH subsystem is not available.")
        print(f"  This means port {port} is likely the CLI/SSH port, not the NETCONF port.")
        if port != 830:
            print(f"\n  👉  Try the default NETCONF port:")
            print(f"     python3 nokia_olt_client.py -H {host} -P 830 -u {client.username} -p '...' probe")
        print(f"\n  If port 830 also fails, NETCONF may need to be enabled on the OLT.")

    except AuthenticationError:
        print("❌  NETCONF auth failed (SSH works but NETCONF access denied)")
        print(f"\n  The user may need 'access netconf' configured:")
        print(f"    configure system security user <user> access netconf")

    except Exception as e:
        err = str(e).strip()
        is_eof = isinstance(e.__cause__, EOFError) or "EOF" in str(e) or "EOF" in type(e).__name__
        if is_eof:
            print(f"❌  NETCONF subsystem rejected (EOF)")
            print(f"\n  Port {port} does not have the NETCONF subsystem.")
            if port != 830:
                print(f"  👉  Try: -P 830")
        else:
            print(f"❌  {type(e).__name__}: {err or '(empty)'}")
            if not legacy:
                print(f"\n  Try: --ssh-legacy")
        if client.debug:
            traceback.print_exc()

    print()


# ══════════════════════════════════════════════
# Argument Parser
# ══════════════════════════════════════════════

def build_parser():
    p = argparse.ArgumentParser(
        prog="nokia_olt_client",
        description="Nokia LightSpan MF OLT — NETCONF/YANG Client",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -H 10.0.0.1 -u admin -p secret capabilities
  %(prog)s -H 10.0.0.1 -u admin -p secret schemas --list
  %(prog)s -H 10.0.0.1 -u admin -p secret schemas --download nokia-conf
  %(prog)s -H 10.0.0.1 -u admin -p secret config
  %(prog)s -H 10.0.0.1 -u admin -p secret config --section system --format json
  %(prog)s -H 10.0.0.1 -u admin -p secret state --path equipment.ont.optics
  %(prog)s -H 10.0.0.1 -u admin -p secret telemetry --all --format json
  %(prog)s -H 10.0.0.1 -u admin -p secret telemetry --optics --alarms
  %(prog)s -H 10.0.0.1 -u admin -p secret ont --slot 1 --port 1 --ont-id 5
  %(prog)s -H 10.0.0.1 -u admin -p secret get-data --datastore operational --path system
  %(prog)s -H 10.0.0.1 -u admin -p secret health
  %(prog)s -H 10.0.0.1 -u admin -p secret rpc --file my_rpc.xml
  %(prog)s -H 10.0.0.1 -u admin -p secret interactive

  # Diagnose connection issues:
  %(prog)s -H 10.0.0.1 -P 940 -u admin -p secret probe
  %(prog)s -H 10.0.0.1 -P 940 -u admin -p secret --ssh-legacy probe
  %(prog)s -H 10.0.0.1 -P 940 -u admin -p secret --debug probe
        """,
    )

    # ── Connection ────────────────────────────
    c = p.add_argument_group("Connection")
    c.add_argument("--host", "-H", default=DEFAULT_HOST,
                   help=f"OLT IP/hostname (default: {DEFAULT_HOST})")
    c.add_argument("--port", "-P", type=int, default=DEFAULT_PORT,
                   help=f"NETCONF port (default: {DEFAULT_PORT})")
    c.add_argument("--username", "-u", default=DEFAULT_USER,
                   help=f"Username (default: {DEFAULT_USER})")
    c.add_argument("--password", "-p", default=DEFAULT_PASS,
                   help=f"Password (default: {DEFAULT_PASS})")
    c.add_argument("--timeout", "-t", type=int, default=DEFAULT_TIMEOUT,
                   help=f"Timeout seconds (default: {DEFAULT_TIMEOUT})")
    c.add_argument("--hostkey-verify", action="store_true",
                   help="Enable SSH host key verification")
    c.add_argument("--verbose", "-v", action="store_true",
                   help="Verbose logging")
    c.add_argument("--debug", action="store_true",
                   help="Full debug logging (paramiko + ncclient SSH trace)")
    c.add_argument("--ssh-legacy", action="store_true",
                   help="Enable legacy SSH algorithms (KEX, ciphers, MACs) "
                        "for older Nokia devices")

    # ── YANG Namespace Overrides ──────────────
    ns = p.add_argument_group("YANG Namespaces (override if needed)")
    ns.add_argument("--conf-ns", default=NOKIA_CONF_NS,
                    help=f"Config namespace (default: {NOKIA_CONF_NS})")
    ns.add_argument("--state-ns", default=NOKIA_STATE_NS,
                    help=f"State namespace (default: {NOKIA_STATE_NS})")

    # ── Subcommands ───────────────────────────
    sub = p.add_subparsers(dest="command")

    # capabilities
    s = sub.add_parser("capabilities", aliases=["caps"],
                       help="List NETCONF capabilities and YANG modules")
    s.add_argument("-o", "--output", metavar="FILE")

    # schemas
    s = sub.add_parser("schemas",
                       help="List or download YANG schemas via <get-schema>")
    s.add_argument("--list", action="store_true", default=True,
                   help="List available YANG modules (default)")
    s.add_argument("--download", "-d", metavar="MODULE",
                   help="Download a specific YANG module by name")
    s.add_argument("--revision", metavar="DATE",
                   help="Module revision date for download")
    s.add_argument("--output-dir", metavar="DIR", default=".",
                   help="Directory to save downloaded schemas")
    s.add_argument("-o", "--output", metavar="FILE",
                   help="Save module list to file")

    # telemetry
    s = sub.add_parser("telemetry", aliases=["telem", "tel"],
                       help="Retrieve operational telemetry via <get>")
    s.add_argument("--all", "-a", action="store_true")
    for cat, info in TELEMETRY_FILTERS.items():
        s.add_argument(f"--{cat}", action="store_true", help=info["description"])
    s.add_argument("--format", "-f", choices=["xml", "json", "md-cli"],
                   help="Output format (Nokia extension)")
    s.add_argument("-o", "--output", metavar="FILE")
    s.add_argument("--json", "-j", metavar="FILE",
                   help="Save as JSON file")

    # ont
    s = sub.add_parser("ont", help="Query specific ONT by address")
    s.add_argument("--shelf", type=int, default=1)
    s.add_argument("--slot", type=int, required=True)
    s.add_argument("--port", type=int, required=True)
    s.add_argument("--ont-id", type=int, default=None)
    s.add_argument("--format", "-f", choices=["xml", "json", "md-cli"])
    s.add_argument("-o", "--output", metavar="FILE")

    # config
    s = sub.add_parser("config", aliases=["cfg"],
                       help="Pull configuration via <get-config>")
    s.add_argument("--section", "-s", default="running",
                   choices=list(CONFIG_FILTERS.keys()))
    s.add_argument("--format", "-f", choices=["xml", "json", "md-cli"],
                   help="Output format (Nokia extension)")
    s.add_argument("-o", "--output", metavar="FILE")

    # state
    s = sub.add_parser("state",
                       help="Query state path (e.g. 'system' or 'equipment.ont.optics')")
    s.add_argument("--path", required=True,
                   help="Dot or slash separated path under <state>")
    s.add_argument("--format", "-f", choices=["xml", "json", "md-cli"])
    s.add_argument("-o", "--output", metavar="FILE")

    # get-data (NMDA)
    s = sub.add_parser("get-data",
                       help="NMDA <get-data> for any datastore")
    s.add_argument("--datastore", "-d", default="running",
                   choices=["running", "candidate", "intended", "operational"])
    s.add_argument("--path", help="Optional subtree path")
    s.add_argument("--format", "-f", choices=["xml", "json", "md-cli"])
    s.add_argument("-o", "--output", metavar="FILE")

    # health
    s = sub.add_parser("health", aliases=["hc"],
                       help="Quick health check")
    s.add_argument("--format", "-f", choices=["xml", "json", "md-cli"])
    s.add_argument("-o", "--output", metavar="FILE")

    # rpc
    s = sub.add_parser("rpc", help="Send a raw NETCONF RPC")
    s.add_argument("--file", metavar="FILE", help="RPC XML file")
    s.add_argument("--xml", "-x", metavar="XML", help="Inline RPC XML")
    s.add_argument("-o", "--output", metavar="FILE")

    # interactive
    s = sub.add_parser("interactive", aliases=["shell"],
                       help="Interactive NETCONF session")
    s.add_argument("-o", "--output", metavar="FILE")

    # list
    sub.add_parser("list", aliases=["ls"],
                   help="List telemetry categories and config sections")

    # probe
    sub.add_parser("probe",
                   help="Test SSH/NETCONF connectivity (diagnose connection issues)")

    return p


# ══════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════

def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if args.command in ("list", "ls"):
        print("\n📡  Telemetry Categories (<get> with state namespace):")
        print("-" * 72)
        for cat, info in TELEMETRY_FILTERS.items():
            print(f"  --{cat:20s}  {info['description']}")
        print(f"\n📋  Config Sections (<get-config> --section <n>):")
        print("-" * 72)
        for sec, info in CONFIG_FILTERS.items():
            filt = "full (no filter)" if info["filter"] is None else "subtree"
            print(f"  {sec:20s}  {info['description']}  [{filt}]")
        print(f"\n🔧  Nokia YANG Namespaces:")
        print(f"  Config: {NOKIA_CONF_NS}")
        print(f"  State:  {NOKIA_STATE_NS}")
        print(f"  BOF:    {NOKIA_BOF_NS}")
        print()
        return

    client = NokiaNetconfYANGClient(
        host=args.host,
        port=args.port,
        username=args.username,
        password=args.password,
        timeout=args.timeout,
        conf_ns=getattr(args, "conf_ns", NOKIA_CONF_NS),
        state_ns=getattr(args, "state_ns", NOKIA_STATE_NS),
        verbose=args.verbose,
        debug=getattr(args, "debug", False),
        hostkey_verify=getattr(args, "hostkey_verify", False),
        ssh_legacy=getattr(args, "ssh_legacy", False),
    )

    dispatch = {
        "capabilities": cmd_capabilities, "caps": cmd_capabilities,
        "schemas": cmd_schemas,
        "telemetry": cmd_telemetry, "telem": cmd_telemetry, "tel": cmd_telemetry,
        "ont": cmd_ont,
        "config": cmd_config, "cfg": cmd_config,
        "state": cmd_state,
        "get-data": cmd_get_data,
        "health": cmd_health, "hc": cmd_health,
        "rpc": cmd_rpc,
        "interactive": cmd_interactive, "shell": cmd_interactive,
        "probe": cmd_probe,
    }

    handler = dispatch.get(args.command)
    if handler:
        handler(args, client)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
