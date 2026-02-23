"""
Nokia MF OLT NETCONF Client
============================
A production-ready NETCONF client for Nokia Multi-Family (MF) OLT platforms,
supporting the 7360 ISAM FX / FX-16 and related MF-series devices.

Dependencies:
    pip install ncclient lxml

Nokia MF OLTs support NETCONF over SSH (RFC 6241) and expose Nokia-specific
YANG models under the nokia-state / nokia-conf namespaces.
"""

from __future__ import annotations

import logging
import re
from contextlib import contextmanager
from typing import Any, Generator, Optional
from xml.etree import ElementTree as ET

from lxml import etree
from ncclient import manager
from ncclient.xml_ import to_ele

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logger = logging.getLogger("nokia_mf_olt")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

# ---------------------------------------------------------------------------
# Nokia YANG / XML namespaces for MF OLT
# ---------------------------------------------------------------------------
NS = {
    "nc": "urn:ietf:params:xml:ns:netconf:base:1.0",
    "nokia-conf": "urn:nokia.com:sros:ns:yang:sr:conf",
    "nokia-state": "urn:nokia.com:sros:ns:yang:sr:state",
    "nokia-olt-conf": "urn:nokia.com:sros:ns:yang:sr:conf-olt",
    "nokia-olt-state": "urn:nokia.com:sros:ns:yang:sr:state-olt",
    "nokia-types-olt": "urn:nokia.com:sros:ns:yang:sr:types-olt",
}

NOKIA_CONF_NS = NS["nokia-conf"]
NOKIA_STATE_NS = NS["nokia-state"]


# ---------------------------------------------------------------------------
# Helper utilities
# ---------------------------------------------------------------------------

def _xml_to_dict(element: etree._Element) -> dict:
    """Recursively convert an lxml element to a plain Python dict."""
    result: dict[str, Any] = {}
    for child in element:
        tag = re.sub(r"\{.*?\}", "", child.tag)  # strip namespace
        value = _xml_to_dict(child) if len(child) else (child.text or "")
        if tag in result:
            if not isinstance(result[tag], list):
                result[tag] = [result[tag]]
            result[tag].append(value)
        else:
            result[tag] = value
    return result


def _build_filter(xpath_or_subtree_xml: str, filter_type: str = "subtree") -> str:
    """
    Wrap raw XML or an xpath string into a NETCONF <filter> element.

    filter_type: 'subtree' | 'xpath'
    """
    if filter_type == "xpath":
        return f'<filter type="xpath" select="{xpath_or_subtree_xml}"/>'
    return f"<filter>{xpath_or_subtree_xml}</filter>"


# ---------------------------------------------------------------------------
# Main client class
# ---------------------------------------------------------------------------

class NokiaMFOltClient:
    """
    NETCONF client for Nokia Multi-Family OLT devices (7360 ISAM FX series).

    Usage::

        with NokiaMFOltClient("192.0.2.1", "admin", "secret") as olt:
            info = olt.get_system_info()
            print(info)
    """

    DEFAULT_PORT = 830
    DEFAULT_TIMEOUT = 60  # seconds

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = DEFAULT_PORT,
        timeout: int = DEFAULT_TIMEOUT,
        hostkey_verify: bool = False,
        device_params: Optional[dict] = None,
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.timeout = timeout
        self.hostkey_verify = hostkey_verify
        # Nokia SROS / MF device family for ncclient
        self.device_params = device_params or {"name": "sros"}
        self._mgr: Optional[manager.Manager] = None

    # ------------------------------------------------------------------
    # Connection management
    # ------------------------------------------------------------------

    def connect(self) -> None:
        """Open a NETCONF session to the OLT."""
        logger.info("Connecting to %s:%d …", self.host, self.port)
        self._mgr = manager.connect(
            host=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            timeout=self.timeout,
            hostkey_verify=self.hostkey_verify,
            device_params=self.device_params,
            look_for_keys=False,
            allow_agent=False,
        )
        logger.info("NETCONF session established (session-id=%s)", self._mgr.session_id)

    def disconnect(self) -> None:
        """Close the NETCONF session cleanly."""
        if self._mgr and self._mgr.connected:
            self._mgr.close_session()
            logger.info("Disconnected from %s", self.host)
        self._mgr = None

    def __enter__(self) -> "NokiaMFOltClient":
        self.connect()
        return self

    def __exit__(self, *_: Any) -> None:
        self.disconnect()

    @property
    def mgr(self) -> manager.Manager:
        if self._mgr is None or not self._mgr.connected:
            raise RuntimeError("Not connected. Call connect() first.")
        return self._mgr

    # ------------------------------------------------------------------
    # Low-level NETCONF operations
    # ------------------------------------------------------------------

    def get(self, subtree_filter_xml: str) -> etree._Element:
        """<get> operational state using a subtree filter."""
        filt = _build_filter(subtree_filter_xml)
        reply = self.mgr.get(filter=to_ele(filt))
        return etree.fromstring(reply.xml.encode())

    def get_config(
        self,
        subtree_filter_xml: str,
        source: str = "running",
    ) -> etree._Element:
        """<get-config> from the specified datastore."""
        filt = _build_filter(subtree_filter_xml)
        reply = self.mgr.get_config(source=source, filter=to_ele(filt))
        return etree.fromstring(reply.xml.encode())

    def edit_config(
        self,
        config_xml: str,
        target: str = "candidate",
        default_operation: str = "merge",
    ) -> None:
        """
        <edit-config> on the target datastore.

        After editing the candidate, call commit() to apply changes.
        """
        config_ele = to_ele(
            f'<config xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0">'
            f"{config_xml}</config>"
        )
        self.mgr.edit_config(
            target=target,
            config=config_ele,
            default_operation=default_operation,
        )
        logger.debug("edit-config on '%s' datastore succeeded", target)

    def commit(self, confirmed: bool = False, timeout: int = 60) -> None:
        """Commit the candidate datastore."""
        if confirmed:
            self.mgr.commit(confirmed=True, timeout=timeout)
        else:
            self.mgr.commit()
        logger.info("Commit successful on %s", self.host)

    def discard_changes(self) -> None:
        """Discard pending candidate changes."""
        self.mgr.discard_changes()
        logger.info("Candidate changes discarded on %s", self.host)

    def lock(self, target: str = "candidate") -> None:
        self.mgr.lock(target=target)

    def unlock(self, target: str = "candidate") -> None:
        self.mgr.unlock(target=target)

    @contextmanager
    def locked(self, target: str = "candidate") -> Generator:
        """Context manager that locks/unlocks a datastore around a block."""
        self.lock(target)
        try:
            yield
        finally:
            self.unlock(target)

    # ------------------------------------------------------------------
    # System / chassis information
    # ------------------------------------------------------------------

    def get_system_info(self) -> dict:
        """Return basic system information (hostname, software, chassis)."""
        filter_xml = f"""
        <state xmlns="{NOKIA_STATE_NS}">
            <system>
                <oper-name/>
                <version>
                    <version-number/>
                    <build-number/>
                </version>
                <uptime/>
                <platform/>
            </system>
        </state>
        """
        root = self.get(filter_xml)
        state = root.find(".//{%s}state" % NOKIA_STATE_NS)
        return _xml_to_dict(state) if state is not None else {}

    def get_capabilities(self) -> list[str]:
        """Return the list of NETCONF capabilities advertised by the device."""
        return list(self.mgr.server_capabilities)

    # ------------------------------------------------------------------
    # OLT-specific: ONT / ONU management
    # ------------------------------------------------------------------

    def get_onts(self, pon_id: Optional[str] = None) -> list[dict]:
        """
        Retrieve all ONTs (or those on a specific PON port).

        Args:
            pon_id: Optional PON port identifier, e.g. "1/1/1/1".

        Returns:
            List of dicts, one per ONT.
        """
        pon_filter = f"<pon-id>{pon_id}</pon-id>" if pon_id else ""
        filter_xml = f"""
        <state xmlns="{NOKIA_STATE_NS}">
            <port>
                <olt>
                    <ont>
                        {pon_filter}
                        <ont-id/>
                        <oper-state/>
                        <serial-number/>
                        <vendor-id/>
                        <sw-version/>
                        <pon-id/>
                        <last-registration-time/>
                        <last-deregistration-time/>
                        <distance/>
                        <rx-optical-level/>
                        <tx-optical-level/>
                    </ont>
                </olt>
            </port>
        </state>
        """
        root = self.get(filter_xml)
        ont_elements = root.findall(
            ".//{%s}ont" % NOKIA_STATE_NS
        )
        return [_xml_to_dict(o) for o in ont_elements]

    def get_ont_detail(self, pon_id: str, ont_id: str) -> dict:
        """
        Retrieve detailed state for a single ONT.

        Args:
            pon_id:  PON port, e.g. "1/1/1/1"
            ont_id:  ONT ID within that PON, e.g. "1"
        """
        filter_xml = f"""
        <state xmlns="{NOKIA_STATE_NS}">
            <port>
                <olt>
                    <ont>
                        <pon-id>{pon_id}</pon-id>
                        <ont-id>{ont_id}</ont-id>
                        <oper-state/>
                        <serial-number/>
                        <vendor-id/>
                        <sw-version/>
                        <distance/>
                        <rx-optical-level/>
                        <tx-optical-level/>
                        <gem-ports/>
                        <t-conts/>
                    </ont>
                </olt>
            </port>
        </state>
        """
        root = self.get(filter_xml)
        ont_els = root.findall(".//{%s}ont" % NOKIA_STATE_NS)
        return _xml_to_dict(ont_els[0]) if ont_els else {}

    def provision_ont(
        self,
        pon_id: str,
        ont_id: str,
        serial_number: str,
        description: str = "",
        ont_profile: str = "default",
    ) -> None:
        """
        Provision a new ONT on a PON port.

        Args:
            pon_id:        PON port identifier, e.g. "1/1/1/1"
            ont_id:        ONT slot, e.g. "1"
            serial_number: ONT serial number (8-byte hex, e.g. "ALCS12345678")
            description:   Human-readable description
            ont_profile:   ONT profile name to apply
        """
        config_xml = f"""
        <configure xmlns="{NOKIA_CONF_NS}">
            <port>
                <olt>
                    <ont>
                        <pon-id>{pon_id}</pon-id>
                        <ont-id>{ont_id}</ont-id>
                        <serial-number>{serial_number}</serial-number>
                        <description>{description}</description>
                        <ont-profile-id>{ont_profile}</ont-profile-id>
                        <admin-state>enable</admin-state>
                    </ont>
                </olt>
            </port>
        </configure>
        """
        with self.locked():
            self.edit_config(config_xml)
            self.commit()
        logger.info("Provisioned ONT %s on PON %s (SN=%s)", ont_id, pon_id, serial_number)

    def deprovision_ont(self, pon_id: str, ont_id: str) -> None:
        """Remove an ONT configuration entry."""
        config_xml = f"""
        <configure xmlns="{NOKIA_CONF_NS}">
            <port>
                <olt>
                    <ont nc:operation="delete"
                         xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0">
                        <pon-id>{pon_id}</pon-id>
                        <ont-id>{ont_id}</ont-id>
                    </ont>
                </olt>
            </port>
        </configure>
        """
        with self.locked():
            self.edit_config(config_xml)
            self.commit()
        logger.info("Deprovisioned ONT %s on PON %s", ont_id, pon_id)

    # ------------------------------------------------------------------
    # OLT-specific: PON port management
    # ------------------------------------------------------------------

    def get_pon_ports(self) -> list[dict]:
        """Return state for all PON ports on the OLT."""
        filter_xml = f"""
        <state xmlns="{NOKIA_STATE_NS}">
            <port>
                <olt>
                    <pon-port>
                        <pon-id/>
                        <oper-state/>
                        <admin-state/>
                        <ont-count/>
                        <tx-power/>
                        <rx-power/>
                    </pon-port>
                </olt>
            </port>
        </state>
        """
        root = self.get(filter_xml)
        return [_xml_to_dict(p) for p in root.findall(".//{%s}pon-port" % NOKIA_STATE_NS)]

    def set_pon_port_admin(self, pon_id: str, admin_state: str) -> None:
        """
        Enable or disable a PON port.

        Args:
            pon_id:      e.g. "1/1/1/1"
            admin_state: "enable" | "disable"
        """
        if admin_state not in ("enable", "disable"):
            raise ValueError("admin_state must be 'enable' or 'disable'")
        config_xml = f"""
        <configure xmlns="{NOKIA_CONF_NS}">
            <port>
                <olt>
                    <pon-port>
                        <pon-id>{pon_id}</pon-id>
                        <admin-state>{admin_state}</admin-state>
                    </pon-port>
                </olt>
            </port>
        </configure>
        """
        with self.locked():
            self.edit_config(config_xml)
            self.commit()
        logger.info("PON port %s admin-state set to '%s'", pon_id, admin_state)

    # ------------------------------------------------------------------
    # OLT-specific: Service / VLAN management
    # ------------------------------------------------------------------

    def get_service_ports(self, ont_pon_id: Optional[str] = None) -> list[dict]:
        """
        Retrieve service port configuration.

        Args:
            ont_pon_id: Optionally filter by PON port.
        """
        pon_filter = f"<pon-id>{ont_pon_id}</pon-id>" if ont_pon_id else ""
        filter_xml = f"""
        <state xmlns="{NOKIA_STATE_NS}">
            <service>
                <vprn>
                    <service-id/>
                    <oper-state/>
                    <sap>
                        {pon_filter}
                        <sap-id/>
                        <oper-state/>
                        <oper-mtu/>
                    </sap>
                </vprn>
            </service>
        </state>
        """
        root = self.get(filter_xml)
        return [_xml_to_dict(s) for s in root.findall(".//{%s}sap" % NOKIA_STATE_NS)]

    def provision_ont_service(
        self,
        pon_id: str,
        ont_id: str,
        gem_port: int,
        vlan_id: int,
        service_type: str = "internet",
        bandwidth_profile: str = "default",
    ) -> None:
        """
        Provision a basic internet service on an ONT port.

        Args:
            pon_id:             PON port, e.g. "1/1/1/1"
            ont_id:             ONT ID, e.g. "1"
            gem_port:           GEM port index (0-4095)
            vlan_id:            Customer-facing VLAN (C-VLAN)
            service_type:       Service profile label (informational)
            bandwidth_profile:  Bandwidth profile name
        """
        config_xml = f"""
        <configure xmlns="{NOKIA_CONF_NS}">
            <port>
                <olt>
                    <ont>
                        <pon-id>{pon_id}</pon-id>
                        <ont-id>{ont_id}</ont-id>
                        <ont-port>
                            <ont-port-id>1</ont-port-id>
                            <gem-port>
                                <gem-port-id>{gem_port}</gem-port-id>
                                <cvlan>{vlan_id}</cvlan>
                                <bandwidth-profile>{bandwidth_profile}</bandwidth-profile>
                                <service-type>{service_type}</service-type>
                            </gem-port>
                        </ont-port>
                    </ont>
                </olt>
            </port>
        </configure>
        """
        with self.locked():
            self.edit_config(config_xml)
            self.commit()
        logger.info(
            "Provisioned service (VLAN %d, GEM %d) on ONT %s/%s",
            vlan_id, gem_port, pon_id, ont_id,
        )

    # ------------------------------------------------------------------
    # Alarms and notifications
    # ------------------------------------------------------------------

    def get_active_alarms(self) -> list[dict]:
        """Retrieve all active alarms from the OLT."""
        filter_xml = f"""
        <state xmlns="{NOKIA_STATE_NS}">
            <system>
                <alarm>
                    <active-alarms>
                        <alarm>
                            <alarm-id/>
                            <severity/>
                            <description/>
                            <raised-time/>
                            <affected-object/>
                        </alarm>
                    </active-alarms>
                </alarm>
            </system>
        </state>
        """
        root = self.get(filter_xml)
        return [_xml_to_dict(a) for a in root.findall(".//{%s}alarm" % NOKIA_STATE_NS)]

    # ------------------------------------------------------------------
    # Optical performance monitoring
    # ------------------------------------------------------------------

    def get_optical_pm(self, pon_id: str, ont_id: str) -> dict:
        """
        Retrieve optical power measurement for a specific ONT.

        Returns rx/tx optical level, BER, and FEC stats.
        """
        filter_xml = f"""
        <state xmlns="{NOKIA_STATE_NS}">
            <port>
                <olt>
                    <ont>
                        <pon-id>{pon_id}</pon-id>
                        <ont-id>{ont_id}</ont-id>
                        <rx-optical-level/>
                        <tx-optical-level/>
                        <ber/>
                        <fec-corrected-bytes/>
                        <fec-uncorrected-bytes/>
                    </ont>
                </olt>
            </port>
        </state>
        """
        root = self.get(filter_xml)
        ont_els = root.findall(".//{%s}ont" % NOKIA_STATE_NS)
        return _xml_to_dict(ont_els[0]) if ont_els else {}

    # ------------------------------------------------------------------
    # Raw / advanced access
    # ------------------------------------------------------------------

    def raw_get(self, filter_xml: str) -> str:
        """
        Execute a raw subtree <get> and return the reply XML as a string.

        Useful for exploratory queries or unsupported data models.
        """
        filt = _build_filter(filter_xml)
        reply = self.mgr.get(filter=to_ele(filt))
        return reply.xml

    def raw_rpc(self, rpc_xml: str) -> str:
        """
        Send an arbitrary RPC and return the raw XML reply.

        Args:
            rpc_xml: Well-formed RPC XML without the <rpc> wrapper.

        Example::

            client.raw_rpc('<get-schema xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"/>')
        """
        reply = self.mgr.dispatch(to_ele(rpc_xml))
        return reply.xml


# ---------------------------------------------------------------------------
# CLI / demo entry point
# ---------------------------------------------------------------------------

def _demo() -> None:
    """Quick smoke-test / demo — edit credentials before running."""
    import json

    HOST = "192.0.2.1"
    USER = "admin"
    PASS = "secret"

    print(f"\n{'='*60}")
    print(f"  Nokia MF OLT NETCONF Client — Demo ({HOST})")
    print(f"{'='*60}\n")

    with NokiaMFOltClient(HOST, USER, PASS) as olt:
        # 1. System info
        print("[1] System Information")
        info = olt.get_system_info()
        print(json.dumps(info, indent=2))

        # 2. NETCONF capabilities
        print("\n[2] Server Capabilities (first 5)")
        caps = olt.get_capabilities()
        for c in caps[:5]:
            print(f"  • {c}")

        # 3. PON ports
        print("\n[3] PON Ports")
        pons = olt.get_pon_ports()
        for p in pons:
            print(f"  • {p}")

        # 4. ONTs
        print("\n[4] All ONTs")
        onts = olt.get_onts()
        for o in onts:
            print(f"  • {o}")

        # 5. Active alarms
        print("\n[5] Active Alarms")
        alarms = olt.get_active_alarms()
        if alarms:
            for a in alarms:
                print(f"  • {a}")
        else:
            print("  (none)")


if __name__ == "__main__":
    _demo()
