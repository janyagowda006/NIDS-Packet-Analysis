"""Offline PCAP & PCAPNG Upload Analysis Service for NIDS.

Safely validates uploaded capture files, parses packets via Scapy/PacketCaptureEngine,
routes every packet through the production NIDSPipeline (PacketDissector ->
TrafficAnalyzer -> 5 Detection Engines -> AlertManager -> SQLite) tagged with
`traffic_source='PCAP'`, prevents duplicate reprocessing via SHA-256 caching,
and enforces configurable file-size and packet-count limits.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from backend.alert import AlertManager, TrafficSource
from backend.capture.sniffer import CaptureError, PCAPReadError, PacketCaptureEngine
from backend.config.loader import load_thresholds
from backend.detection.models import DetectionResult
from backend.pipeline.engine import NIDSPipeline

logger = logging.getLogger(__name__)


class PCAPValidationError(CaptureError):
    """Raised when an uploaded PCAP/PCAPNG file fails validation (extension, size, or empty)."""

    pass


@dataclass
class PCAPAnalysisReport:
    """Comprehensive summary and evidence output from analyzing an offline capture file."""

    filename: str
    file_size_bytes: int
    file_hash: str
    traffic_source: str = TrafficSource.PCAP
    total_packets: int = 0
    truncated_at_limit: bool = False
    max_packet_limit: int = 50000
    protocol_counts: Dict[str, int] = field(default_factory=dict)
    suspicious_packets: int = 0
    alerts_generated: int = 0
    alert_ids: List[int] = field(default_factory=list)
    detections: List[DetectionResult] = field(default_factory=list)
    detected_attack_types: List[str] = field(default_factory=list)
    severity_counts: Dict[str, int] = field(default_factory=dict)
    source_ips: List[str] = field(default_factory=list)
    destination_ips: List[str] = field(default_factory=list)
    observed_source_ips: List[str] = field(default_factory=list)
    observed_destination_ips: List[str] = field(default_factory=list)
    duration_ms: float = 0.0
    duplicate_skipped: bool = False


class PCAPFileAnalyzer:
    """Coordinates safe offline validation and production pipeline analysis for uploaded captures."""

    def __init__(
        self,
        db_path: Optional[str | Path] = None,
        config_path: Optional[str | Path] = None,
        alert_manager: Optional[AlertManager] = None,
        pipeline: Optional[NIDSPipeline] = None,
        max_file_size_mb: Optional[float] = None,
        max_packet_count: Optional[int] = None,
        allowed_extensions: Optional[Tuple[str, ...] | List[str]] = None,
    ) -> None:
        self.config_path = config_path
        cfg = load_thresholds(config_path)
        pcap_cfg = cfg.get("pcap_analysis", {})

        self.max_file_size_mb: float = float(
            max_file_size_mb
            if max_file_size_mb is not None
            else pcap_cfg.get("max_file_size_mb", 25)
        )
        self.max_packet_count: int = int(
            max_packet_count
            if max_packet_count is not None
            else pcap_cfg.get("max_packet_count", 50000)
        )
        raw_exts = (
            allowed_extensions
            if allowed_extensions is not None
            else pcap_cfg.get("allowed_extensions", [".pcap", ".pcapng"])
        )
        self.allowed_extensions: Set[str] = {str(ext).strip().lower() for ext in raw_exts}

        self.pipeline = pipeline or NIDSPipeline(
            config_path=config_path,
            db_path=db_path,
            alert_manager=alert_manager,
        )
        self._capture_engine: PacketCaptureEngine = self.pipeline.capture_engine
        self._analyzed_cache: Dict[Tuple[str, int], PCAPAnalysisReport] = {}

    @property
    def alert_manager(self) -> AlertManager:
        return self.pipeline.alert_manager

    @property
    def max_file_size_bytes(self) -> int:
        return int(self.max_file_size_mb * 1024 * 1024)

    def has_analyzed_hash(self, file_hash: str) -> bool:
        """Return True if a capture file with this SHA-256 digest was already analyzed."""
        return any(cached_hash == file_hash for cached_hash, _ in self._analyzed_cache)

    def clear_cache(self) -> None:
        """Clear in-memory duplicate-prevention digest cache."""
        self._analyzed_cache.clear()

    def clear_pcap_alerts(self) -> int:
        """Delete only offline PCAP alerts from SQLite while preserving LIVE and SIMULATED alerts."""
        self.clear_cache()
        return self.alert_manager.clear_pcap_alerts()

    def validate_upload(
        self,
        filename: str,
        file_bytes: bytes,
        max_file_size_mb: Optional[float] = None,
    ) -> Tuple[str, str]:
        """Validate uploaded capture filename, extension, non-emptiness, and file-size limit.

        Returns `(clean_filename, extension_lower)`. Raises `PCAPValidationError` on invalid input.
        """
        if not filename or not str(filename).strip():
            raise PCAPValidationError("No filename provided for capture upload.")

        clean_name = Path(str(filename)).name
        ext = Path(clean_name).suffix.lower()
        if ext not in self.allowed_extensions:
            allowed_display = ", ".join(sorted(self.allowed_extensions))
            raise PCAPValidationError(
                f"Unsupported file type '{ext or 'none'}'. Allowed extensions: {allowed_display}."
            )

        if not isinstance(file_bytes, (bytes, bytearray)) or len(file_bytes) == 0:
            raise PCAPValidationError(f"Uploaded capture file '{clean_name}' is empty (0 bytes).")

        limit_mb = self.max_file_size_mb if max_file_size_mb is None else float(max_file_size_mb)
        if limit_mb <= 0:
            raise PCAPValidationError(f"Configured file size limit must be positive (got {limit_mb} MB).")

        max_bytes = int(limit_mb * 1024 * 1024)
        actual_bytes = len(file_bytes)
        if actual_bytes > max_bytes:
            actual_mb = actual_bytes / (1024 * 1024)
            raise PCAPValidationError(
                f"Uploaded file '{clean_name}' ({actual_mb:.2f} MB) exceeds the configured size limit of {limit_mb:.2f} MB."
            )

        return clean_name, ext

    def analyze_bytes(
        self,
        filename: str,
        file_bytes: bytes,
        max_packets: Optional[int] = None,
        skip_duplicate: bool = True,
        progress_callback: Optional[Callable[[int, int], None]] = None,
    ) -> PCAPAnalysisReport:
        """Validate uploaded `.pcap`/`.pcapng` bytes safely and analyze packets via NIDSPipeline."""
        clean_name, ext = self.validate_upload(filename, file_bytes)

        effective_limit = int(max_packets if max_packets is not None else self.max_packet_count)
        if effective_limit <= 0:
            raise PCAPValidationError(
                f"Configured packet limit must be greater than zero (received {effective_limit})."
            )

        file_hash = hashlib.sha256(file_bytes).hexdigest()
        cache_key = (file_hash, effective_limit)
        if skip_duplicate and cache_key in self._analyzed_cache:
            cached = self._analyzed_cache[cache_key]
            return PCAPAnalysisReport(
                filename=clean_name,
                file_size_bytes=cached.file_size_bytes,
                file_hash=cached.file_hash,
                traffic_source=TrafficSource.PCAP,
                total_packets=cached.total_packets,
                truncated_at_limit=cached.truncated_at_limit,
                max_packet_limit=cached.max_packet_limit,
                protocol_counts=dict(cached.protocol_counts),
                suspicious_packets=cached.suspicious_packets,
                alerts_generated=cached.alerts_generated,
                alert_ids=list(cached.alert_ids),
                detections=list(cached.detections),
                detected_attack_types=list(cached.detected_attack_types),
                severity_counts=dict(cached.severity_counts),
                source_ips=list(cached.source_ips),
                destination_ips=list(cached.destination_ips),
                observed_source_ips=list(cached.observed_source_ips),
                observed_destination_ips=list(cached.observed_destination_ips),
                duration_ms=cached.duration_ms,
                duplicate_skipped=True,
            )

        tmp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(
                prefix="nids_upload_",
                suffix=ext,
                delete=False,
            ) as tmp_file:
                tmp_file.write(file_bytes)
                tmp_path = Path(tmp_file.name)

            report = self._analyze_path_internal(
                filepath=tmp_path,
                display_name=clean_name,
                file_size_bytes=len(file_bytes),
                file_hash=file_hash,
                effective_limit=effective_limit,
                progress_callback=progress_callback,
            )
            self._analyzed_cache[cache_key] = report
            return report
        finally:
            if tmp_path is not None and tmp_path.exists():
                try:
                    os.unlink(tmp_path)
                except OSError as exc:
                    logger.warning("Could not remove temporary capture file '%s': %s", tmp_path, exc)

    def analyze_file(
        self,
        filepath: str | Path,
        max_packets: Optional[int] = None,
        skip_duplicate: bool = True,
        progress_callback: Optional[Callable[[int, int], None]] = None,
    ) -> PCAPAnalysisReport:
        """Analyze an existing local `.pcap`/`.pcapng` file safely through NIDSPipeline."""
        path = Path(filepath)
        if not path.is_file():
            raise PCAPReadError(f"Capture file not found: {filepath}")

        file_bytes = path.read_bytes()
        return self.analyze_bytes(
            filename=path.name,
            file_bytes=file_bytes,
            max_packets=max_packets,
            skip_duplicate=skip_duplicate,
            progress_callback=progress_callback,
        )

    def _analyze_path_internal(
        self,
        filepath: Path,
        display_name: str,
        file_size_bytes: int,
        file_hash: str,
        effective_limit: int,
        progress_callback: Optional[Callable[[int, int], None]],
    ) -> PCAPAnalysisReport:
        """Stream packets from disk via Scapy and execute production NIDSPipeline."""
        start_wall = time.perf_counter()

        # Reset detector sliding windows & traffic analyzer so each PCAP is isolated cleanly
        self.pipeline.reset()

        protocol_counts: Counter[str] = Counter()
        severity_counts: Counter[str] = Counter()
        alert_src_ips: Set[str] = set()
        alert_dst_ips: Set[str] = set()
        observed_src_ips: Set[str] = set()
        observed_dst_ips: Set[str] = set()
        detections: List[DetectionResult] = []
        alert_ids: List[int] = []
        suspicious_packets = 0
        total_packets = 0
        truncated = False

        # Request effective_limit + 1 packets so we detect truncation accurately
        with contextlib.closing(
            self._capture_engine.stream_pcap(filepath, count=effective_limit + 1)
        ) as stream:
            for raw_pkt in stream:
                if total_packets >= effective_limit:
                    truncated = True
                    break

                res = self.pipeline.process_packet(raw_pkt, traffic_source=TrafficSource.PCAP)
                total_packets += 1

                proto = res.packet.protocol or "UNKNOWN"
                protocol_counts[proto] += 1
                if res.packet.src_ip:
                    observed_src_ips.add(res.packet.src_ip)
                if res.packet.dst_ip:
                    observed_dst_ips.add(res.packet.dst_ip)

                if res.detections:
                    suspicious_packets += 1
                    detections.extend(res.detections)
                    alert_ids.extend(res.alert_ids)
                    for det in res.detections:
                        severity_counts[det.severity] += 1
                        if det.src_ip:
                            alert_src_ips.add(det.src_ip)
                        if det.dst_ip:
                            alert_dst_ips.add(det.dst_ip)

                if progress_callback and (total_packets == 1 or total_packets % 20 == 0):
                    progress_callback(total_packets, effective_limit)

        if total_packets == 0:
            raise PCAPValidationError(f"Capture file '{display_name}' contains 0 readable packets.")

        if progress_callback:
            progress_callback(total_packets, total_packets if not truncated else effective_limit)

        elapsed_ms = (time.perf_counter() - start_wall) * 1000.0
        detected_types = sorted({d.alert_type for d in detections})

        return PCAPAnalysisReport(
            filename=display_name,
            file_size_bytes=file_size_bytes,
            file_hash=file_hash,
            traffic_source=TrafficSource.PCAP,
            total_packets=total_packets,
            truncated_at_limit=truncated,
            max_packet_limit=effective_limit,
            protocol_counts=dict(sorted(protocol_counts.items(), key=lambda x: (-x[1], x[0]))),
            suspicious_packets=suspicious_packets,
            alerts_generated=len(alert_ids),
            alert_ids=alert_ids,
            detections=detections,
            detected_attack_types=detected_types,
            severity_counts=dict(severity_counts),
            source_ips=sorted(alert_src_ips),
            destination_ips=sorted(alert_dst_ips),
            observed_source_ips=sorted(observed_src_ips),
            observed_destination_ips=sorted(observed_dst_ips),
            duration_ms=round(elapsed_ms, 2),
            duplicate_skipped=False,
        )
