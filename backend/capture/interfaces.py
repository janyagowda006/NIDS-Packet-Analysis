"""Network interface discovery module for NIDS.

Provides cross-platform representation and enumeration of local network
interfaces (Windows and Linux VM) with safe handling of missing metadata.
"""

from __future__ import annotations

import logging
import platform
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# Patterns identifying low-level Windows virtual/filter miniports that clutter UI dropdowns
_VIRTUAL_FILTER_KEYWORDS = (
    "wfp native mac layer",
    "wfp 802.3 mac layer",
    "qos packet scheduler",
    "virtual wifi filter",
    "native wifi filter",
    "wan miniport",
    "kernel debug",
    "teredo tunneling",
    "ip-https",
    "6to4 adapter",
)


@dataclass
class NetworkInterface:
    """Represents a discovered network interface and its basic properties."""

    name: str
    description: Optional[str] = None
    mac_address: Optional[str] = None
    ipv4_address: Optional[str] = None
    status: str = "unknown"
    is_loopback: bool = False
    guid: Optional[str] = None

    def to_dict(self) -> Dict[str, Optional[str | bool]]:
        """Return a dictionary representation suitable for display/serialization."""
        return {
            "name": self.name,
            "description": self.description,
            "mac_address": self.mac_address,
            "ipv4_address": self.ipv4_address,
            "status": self.status,
            "is_loopback": self.is_loopback,
            "guid": self.guid,
        }

    def __str__(self) -> str:
        ip_display = self.ipv4_address or "No IPv4"
        mac_display = self.mac_address or "No MAC"
        desc = f" ({self.description})" if self.description else ""
        return f"[{self.name}]{desc} - IP: {ip_display}, MAC: {mac_display}, Status: {self.status}"


def is_pcap_driver_available() -> bool:
    """Check whether a live packet-capture driver (e.g.

    Npcap on Windows, libpcap on Linux) is available for layer-2 raw packet sniffing.
    """
    try:
        import scapy.arch  # noqa: F401 - initializes Windows pcap provider & conf.use_pcap cleanly
        from scapy.config import conf

        # On Windows, conf.use_pcap indicates whether winpcap/npcap is loaded
        if platform.system() == "Windows":
            return bool(getattr(conf, "use_pcap", False))
        # On Linux/Unix, raw sockets (AF_PACKET) are generally supported
        return True
    except Exception as exc:
        logger.debug("Failed checking packet capture driver availability: %s", exc)
        return False


def get_network_interfaces() -> List[NetworkInterface]:
    """Discover and return all available network interfaces on the host.

    Handles missing metadata gracefully without raising exceptions.
    Compatible with both Windows host environments and Linux VM environments.
    """
    interfaces: List[NetworkInterface] = []

    try:
        import scapy.arch  # noqa: F401 - populates conf.ifaces without importing full scapy.all dissectors
        from scapy.config import conf

        conf_ifaces = getattr(conf, "ifaces", {})

        for key, iface in conf_ifaces.items():
            try:
                # Resolve primary name
                display_name = getattr(iface, "name", None) or str(key)
                description = getattr(iface, "description", None)

                # MAC address (clean or None)
                mac = getattr(iface, "mac", None)
                if mac and str(mac).strip():
                    mac_clean = str(mac).strip().lower()
                else:
                    mac_clean = None

                # IPv4 address (clean or None)
                ip = getattr(iface, "ip", None)
                if ip and str(ip).strip() and str(ip).strip() != "0.0.0.0":
                    ip_clean = str(ip).strip()
                else:
                    ip_clean = None

                # Loopback check
                is_loopback = False
                name_lower = display_name.lower()
                desc_lower = (description or "").lower()
                if (
                    "loopback" in name_lower
                    or "loopback" in desc_lower
                    or ip_clean == "127.0.0.1"
                ):
                    is_loopback = True

                # Determine basic status
                # If an interface has an active non-APIPA IP and MAC, consider it up
                status = "unknown"
                if is_loopback:
                    status = "up"
                elif ip_clean and not ip_clean.startswith("169.254."):
                    status = "up"
                elif mac_clean and not ip_clean:
                    status = "down"

                guid = str(key) if str(key).startswith("\\Device\\") else None

                net_if = NetworkInterface(
                    name=display_name,
                    description=description,
                    mac_address=mac_clean,
                    ipv4_address=ip_clean,
                    status=status,
                    is_loopback=is_loopback,
                    guid=guid,
                )
                interfaces.append(net_if)

            except Exception as item_err:
                logger.debug("Error parsing single interface entry [%s]: %s", key, item_err)
                continue

    except Exception as exc:
        logger.error("Failed discovering network interfaces: %s", exc)

    logger.info("Discovered %d network interfaces", len(interfaces))
    return interfaces


def find_interface_by_name(name: str) -> Optional[NetworkInterface]:
    """Find a network interface by matching name, description, or GUID (case-insensitive)."""
    if not name or not name.strip():
        return None

    target = name.strip().lower()
    for iface in get_network_interfaces():
        if iface.name.lower() == target:
            return iface
        if iface.description and iface.description.lower() == target:
            return iface
        if iface.guid and iface.guid.lower() == target:
            return iface

    return None


@dataclass
class CaptureDriverStatus:
    """Structured status of the host OS packet-capture driver (e.g., Npcap on Windows)."""

    available: bool
    platform: str
    driver_name: str
    summary: str
    details: str = ""
    install_instructions: List[str] = field(default_factory=list)


def get_capture_driver_status() -> CaptureDriverStatus:
    """Inspect packet-capture driver availability and provide setup instructions if missing.

    On Windows, performs a fast check for Npcap/WinPcap DLL presence before importing
    Scapy's network stack, then verifies Scapy's `use_pcap` provider status when present.
    """
    import sys

    current_os = platform.system()

    if current_os == "Windows":
        npcap_dir_exists = Path(r"C:\Windows\System32\Npcap").is_dir()
        wpcap_exists = Path(r"C:\Windows\System32\wpcap.dll").is_file() or Path(
            r"C:\Windows\System32\Npcap\wpcap.dll"
        ).is_file()

        # Fast-path when Npcap/WinPcap DLLs are absent and scapy isn't loaded yet
        if not npcap_dir_exists and not wpcap_exists and "scapy" not in sys.modules:
            available = False
        else:
            available = is_pcap_driver_available()

        if available:
            return CaptureDriverStatus(
                available=True,
                platform=current_os,
                driver_name="Npcap",
                summary="Windows packet capture driver (Npcap) is installed and ready.",
                details="Scapy libpcap/Npcap provider is active.",
                install_instructions=[],
            )

        if npcap_dir_exists or wpcap_exists:
            details = (
                "Npcap files appear present on disk, but Scapy cannot initialize the WinPcap-compatible "
                "capture provider. Re-run the Npcap installer with 'Install Npcap in API-compatible Mode' checked "
                "or launch the dashboard from an elevated terminal."
            )
        else:
            details = (
                "Neither Npcap nor WinPcap was detected on this Windows host. Live network capture is unavailable "
                "until Npcap is installed. Offline PCAP analysis and the Attack Simulation Lab work without Npcap."
            )

        return CaptureDriverStatus(
            available=False,
            platform=current_os,
            driver_name="Npcap",
            summary="Npcap capture driver is not available on this Windows host.",
            details=details,
            install_instructions=[
                "1. Download the free Npcap installer from https://npcap.com/",
                "2. Right-click the installer and choose 'Run as administrator'.",
                "3. During setup, enable 'Install Npcap in API-compatible Mode' (and 'Support loopback traffic' if testing 127.0.0.1).",
                "4. Restart your terminal / Streamlit application after installation finishes.",
            ],
        )

    available = is_pcap_driver_available()

    if available:
        return CaptureDriverStatus(
            available=True,
            platform=current_os,
            driver_name="libpcap / AF_PACKET",
            summary=f"Packet capture support detected on {current_os}.",
            details="Raw socket capture requires appropriate privileges (e.g., root or CAP_NET_RAW).",
            install_instructions=[],
        )

    return CaptureDriverStatus(
        available=False,
        platform=current_os,
        driver_name="libpcap",
        summary=f"Live packet capture driver unavailable on {current_os}.",
        details="Ensure libpcap is installed and Scapy can access raw sockets.",
        install_instructions=["Install libpcap via your system package manager and restart the application."],
    )


def _is_virtual_filter_interface(iface: NetworkInterface) -> bool:
    """Return True if the interface represents a noisy Windows filter or WAN miniport shim."""
    combined = f"{iface.name} {iface.description or ''}".lower()
    return any(keyword in combined for keyword in _VIRTUAL_FILTER_KEYWORDS)


def get_selectable_interfaces(include_filters: bool = False) -> List[NetworkInterface]:
    """Return discovered interfaces cleaned and ordered for UI selection.

    Filters out noisy Windows WFP/QoS/WAN miniport entries by default and sorts active
    non-loopback adapters with IPv4 addresses first. Falls back to full list if needed.
    """
    all_ifaces = get_network_interfaces()
    if not all_ifaces:
        return []

    filtered = (
        all_ifaces
        if include_filters
        else [iface for iface in all_ifaces if not _is_virtual_filter_interface(iface)]
    )
    candidates = filtered if filtered else all_ifaces

    def _sort_key(iface: NetworkInterface) -> tuple[int, int, int, str]:
        status_rank = 0 if iface.status == "up" else (1 if iface.status == "unknown" else 2)
        loopback_rank = 1 if iface.is_loopback else 0
        ip_rank = 0 if (iface.ipv4_address and not iface.ipv4_address.startswith("169.254.")) else 1
        return (status_rank, loopback_rank, ip_rank, iface.name.lower())

    return sorted(candidates, key=_sort_key)
