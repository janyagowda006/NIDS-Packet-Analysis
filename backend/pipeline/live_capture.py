"""Background Live Packet Capture Controller for NIDS (Phase 14A).

Manages asynchronous Start/Stop packet capture on real OS interfaces (including Windows
with Npcap), forwarding every captured packet directly through the production NIDSPipeline
with traffic_source='LIVE'. Gracefully handles missing drivers, unavailable interfaces,
and insufficient permissions without crashing the dashboard or replacing live capture
with synthetic packets.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional

from backend.alert import AlertManager, TrafficSource
from backend.capture.interfaces import (
    CaptureDriverStatus,
    find_interface_by_name,
    get_capture_driver_status,
)
from backend.capture.sniffer import (
    CaptureError,
    DriverMissingError,
    InterfaceNotFoundError,
    PacketCaptureEngine,
)
from backend.pipeline.engine import NIDSPipeline

logger = logging.getLogger(__name__)


class CaptureStatusState:
    """Standardized states for the LiveCaptureSession lifecycle."""

    IDLE = "IDLE"
    CAPTURING = "CAPTURING"
    STOPPED = "STOPPED"
    DRIVER_MISSING = "DRIVER_MISSING"
    ERROR = "ERROR"


@dataclass
class LiveCaptureSnapshot:
    """Thread-safe snapshot of live capture progress and counters for dashboard display."""

    status: str = CaptureStatusState.IDLE
    interface: Optional[str] = None
    bpf_filter: Optional[str] = None
    packets_captured: int = 0
    packets_processed: int = 0
    alerts_generated: int = 0
    started_at: Optional[float] = None
    stopped_at: Optional[float] = None
    last_packet_at: Optional[float] = None
    error_message: Optional[str] = None
    protocol_counts: Dict[str, int] = field(default_factory=dict)

    @property
    def is_running(self) -> bool:
        return self.status == CaptureStatusState.CAPTURING


class LiveCaptureSession:
    """Coordinates non-blocking Start/Stop live packet capture into NIDSPipeline."""

    def __init__(
        self,
        db_path: Optional[str | Path] = None,
        config_path: Optional[str | Path] = None,
        alert_manager: Optional[AlertManager] = None,
        pipeline: Optional[NIDSPipeline] = None,
        slice_timeout_seconds: float = 1.0,
    ) -> None:
        self.db_path = db_path
        self.config_path = config_path
        self.slice_timeout_seconds = max(0.2, float(slice_timeout_seconds))

        self.pipeline = pipeline or NIDSPipeline(
            config_path=config_path,
            db_path=db_path,
            alert_manager=alert_manager,
        )
        self.capture_engine = self.pipeline.capture_engine

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._status: str = CaptureStatusState.IDLE
        self._interface: Optional[str] = None
        self._bpf_filter: Optional[str] = None
        self._packets_captured: int = 0
        self._packets_processed: int = 0
        self._alerts_generated: int = 0
        self._started_at: Optional[float] = None
        self._stopped_at: Optional[float] = None
        self._last_packet_at: Optional[float] = None
        self._error_message: Optional[str] = None
        self._protocol_counts: Counter[str] = Counter()

    def get_driver_status(self) -> CaptureDriverStatus:
        """Inspect host packet capture driver status."""
        return get_capture_driver_status()

    def get_snapshot(self) -> LiveCaptureSnapshot:
        """Return a consistent, immutable copy of the current capture state."""
        with self._lock:
            return LiveCaptureSnapshot(
                status=self._status,
                interface=self._interface,
                bpf_filter=self._bpf_filter,
                packets_captured=self._packets_captured,
                packets_processed=self._packets_processed,
                alerts_generated=self._alerts_generated,
                started_at=self._started_at,
                stopped_at=self._stopped_at,
                last_packet_at=self._last_packet_at,
                error_message=self._error_message,
                protocol_counts=dict(self._protocol_counts),
            )

    def start(
        self,
        interface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
        validate_interface: bool = True,
    ) -> LiveCaptureSnapshot:
        """Start background live packet capture on the selected interface.

        Never substitutes synthetic packets when the capture driver is unavailable.
        Instead sets DRIVER_MISSING or ERROR state cleanly and returns the snapshot.
        """
        with self._lock:
            if self._status == CaptureStatusState.CAPTURING and self._thread and self._thread.is_alive():
                return self._unsafe_snapshot()

            driver_status = get_capture_driver_status()
            if not driver_status.available:
                self._status = CaptureStatusState.DRIVER_MISSING
                self._interface = interface
                self._bpf_filter = bpf_filter
                self._error_message = (
                    f"{driver_status.summary} {driver_status.details}"
                ).strip()
                logger.warning("Live capture blocked due to missing driver: %s", self._error_message)
                return self._unsafe_snapshot()

            resolved_iface = interface.strip() if isinstance(interface, str) and interface.strip() else None
            if validate_interface and resolved_iface is not None:
                found = find_interface_by_name(resolved_iface)
                if found is None:
                    self._status = CaptureStatusState.ERROR
                    self._interface = resolved_iface
                    self._error_message = (
                        f"Selected network interface '{resolved_iface}' is unavailable or no longer exists."
                    )
                    logger.warning(self._error_message)
                    return self._unsafe_snapshot()
                # Prefer interface name/guid usable by Scapy
                resolved_iface = found.name

            # Reset session runtime counters cleanly while preserving cumulative DB alerts
            self._stop_event.clear()
            self._interface = resolved_iface or "default"
            self._bpf_filter = bpf_filter.strip() if isinstance(bpf_filter, str) and bpf_filter.strip() else None
            self._packets_captured = 0
            self._packets_processed = 0
            self._alerts_generated = 0
            self._started_at = time.time()
            self._stopped_at = None
            self._last_packet_at = None
            self._error_message = None
            self._protocol_counts.clear()
            self.pipeline.reset()
            self._status = CaptureStatusState.CAPTURING

            self._thread = threading.Thread(
                target=self._capture_loop,
                args=(resolved_iface, self._bpf_filter),
                name="NIDS-LiveCaptureThread",
                daemon=True,
            )
            self._thread.start()
            return self._unsafe_snapshot()

    def stop(self, join_timeout: float = 2.5) -> LiveCaptureSnapshot:
        """Signal the live capture thread to stop and wait briefly for clean shutdown."""
        self._stop_event.set()
        thread_ref: Optional[threading.Thread]
        with self._lock:
            thread_ref = self._thread

        if thread_ref is not None and thread_ref.is_alive():
            thread_ref.join(timeout=join_timeout)

        with self._lock:
            if self._status == CaptureStatusState.CAPTURING:
                self._status = CaptureStatusState.STOPPED
                self._stopped_at = time.time()
            return self._unsafe_snapshot()

    def _capture_loop(self, interface: Optional[str], bpf_filter: Optional[str]) -> None:
        """Worker thread repeatedly capturing short timed slices so Stop responds promptly."""
        try:
            while not self._stop_event.is_set():
                self.capture_engine.capture_live(
                    interface=interface,
                    count=0,
                    timeout=self.slice_timeout_seconds,
                    bpf_filter=bpf_filter,
                    packet_callback=self._handle_packet,
                    stop_event=self._stop_event,
                )
        except DriverMissingError as exc:
            with self._lock:
                self._status = CaptureStatusState.DRIVER_MISSING
                self._error_message = str(exc)
                self._stopped_at = time.time()
            logger.error("Live capture stopped (driver missing): %s", exc)
            return
        except (InterfaceNotFoundError, CaptureError, PermissionError) as exc:
            with self._lock:
                self._status = CaptureStatusState.ERROR
                self._error_message = str(exc)
                self._stopped_at = time.time()
            logger.error("Live capture stopped with error: %s", exc)
            return
        except Exception as exc:
            with self._lock:
                self._status = CaptureStatusState.ERROR
                self._error_message = f"Unexpected live capture failure: {exc}"
                self._stopped_at = time.time()
            logger.exception("Unexpected live capture thread error")
            return

        with self._lock:
            if self._status == CaptureStatusState.CAPTURING:
                self._status = CaptureStatusState.STOPPED
                self._stopped_at = time.time()

    def _handle_packet(self, raw_pkt: Any) -> None:
        """Forward each captured live packet through NIDSPipeline and update metrics."""
        with self._lock:
            self._packets_captured += 1
            self._last_packet_at = time.time()
            result = self.pipeline.process_packet(raw_pkt, traffic_source=TrafficSource.LIVE)
            self._packets_processed += 1
            proto = result.packet.protocol or "UNKNOWN"
            self._protocol_counts[proto] += 1
            self._alerts_generated += len(result.alert_ids)

    def _unsafe_snapshot(self) -> LiveCaptureSnapshot:
        """Return snapshot assuming self._lock is already acquired."""
        return LiveCaptureSnapshot(
            status=self._status,
            interface=self._interface,
            bpf_filter=self._bpf_filter,
            packets_captured=self._packets_captured,
            packets_processed=self._packets_processed,
            alerts_generated=self._alerts_generated,
            started_at=self._started_at,
            stopped_at=self._stopped_at,
            last_packet_at=self._last_packet_at,
            error_message=self._error_message,
            protocol_counts=dict(self._protocol_counts),
        )
