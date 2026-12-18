"""End-to-end NIDS processing pipeline.

Orchestrates the complete flow:
Raw / Mock Packet
       ↓
Packet Dissector (NormalizedPacket)
       ↓
Traffic Analysis & Flow Tracking (TrafficAnalyzer)
       ↓
Modular Detectors (PortScan, SynAnomaly, ARPAnomaly, PingSweep, DNSAnomaly)
       ↓
DetectionResult
       ↓
Alert Manager (AlertManager)
       ↓
SQLite Database (nids_events.db)
       ↓
Streamlit Presentation Layer (frontend/dashboard.py)

Adheres strictly to the core principle: "Analyze first, detect second, explain every alert."
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from backend.alert import AlertManager
from backend.analysis.traffic import TrafficAnalyzer
from backend.capture.sniffer import PacketCaptureEngine
from backend.config.loader import load_thresholds
from backend.detection import (
    ARPAnomalyDetector,
    DNSAnomalyDetector,
    DetectionResult,
    PingSweepDetector,
    PortScanDetector,
    SynAnomalyDetector,
)
from backend.parser.dissector import PacketDissector
from backend.parser.models import NormalizedPacket

logger = logging.getLogger(__name__)


@dataclass
class PipelineResult:
    """Encapsulates the output of a single packet evaluated through the complete NIDS pipeline."""

    packet: NormalizedPacket
    detections: List[DetectionResult] = field(default_factory=list)
    alert_ids: List[int] = field(default_factory=list)

    def __iter__(self) -> Iterator[Any]:
        """Support tuple unpacking: packet, detections, alert_ids = pipeline.process_packet(pkt)."""
        yield self.packet
        yield self.detections
        yield self.alert_ids


class NIDSPipeline:
    """Master orchestration engine connecting capture, dissection, traffic analysis, detection, and persistence."""

    def __init__(
        self,
        config_path: Optional[str | Path] = None,
        db_path: Optional[str | Path] = None,
        alert_manager: Optional[AlertManager] = None,
        traffic_analyzer: Optional[TrafficAnalyzer] = None,
        detectors: Optional[List[Any]] = None,
    ) -> None:
        """Initialize the full NIDS processing pipeline with all modular components.

        Parameters
        ----------
        config_path : Optional[str | Path]
            Path to thresholds.yaml. If omitted, uses default project configuration.
        db_path : Optional[str | Path]
            Path to SQLite database. If omitted, resolved via thresholds.yaml.
        alert_manager : Optional[AlertManager]
            Pre-configured AlertManager instance. If omitted, created automatically.
        traffic_analyzer : Optional[TrafficAnalyzer]
            Pre-configured TrafficAnalyzer instance. If omitted, created automatically.
        detectors : Optional[List[Any]]
            Custom list of detector instances. If omitted, standard Phase 5-9 detectors are initialized.
        """
        self.config_path = config_path
        self.config = load_thresholds(config_path)

        # 1. Alert Persistence Layer (Phase 10)
        if alert_manager is not None:
            self.alert_manager = alert_manager
        else:
            self.alert_manager = AlertManager(db_path=db_path, config_path=config_path)

        # 2. Traffic Analysis Layer (Phase 4)
        if traffic_analyzer is not None:
            self.traffic_analyzer = traffic_analyzer
        else:
            self.traffic_analyzer = TrafficAnalyzer()

        # 3. Detection Layer (Phases 5-9)
        if detectors is not None:
            self.detectors = list(detectors)
            self.port_scan_detector = next((d for d in self.detectors if isinstance(d, PortScanDetector)), None)
            self.syn_anomaly_detector = next((d for d in self.detectors if isinstance(d, SynAnomalyDetector)), None)
            self.arp_anomaly_detector = next((d for d in self.detectors if isinstance(d, ARPAnomalyDetector)), None)
            self.ping_sweep_detector = next((d for d in self.detectors if isinstance(d, PingSweepDetector)), None)
            self.dns_anomaly_detector = next((d for d in self.detectors if isinstance(d, DNSAnomalyDetector)), None)
        else:
            self.port_scan_detector = PortScanDetector(config_path=config_path)
            self.syn_anomaly_detector = SynAnomalyDetector(config_path=config_path)
            self.arp_anomaly_detector = ARPAnomalyDetector(config_path=config_path)
            self.ping_sweep_detector = PingSweepDetector(config_path=config_path)
            self.dns_anomaly_detector = DNSAnomalyDetector(config_path=config_path)

            self.detectors = [
                self.port_scan_detector,
                self.syn_anomaly_detector,
                self.arp_anomaly_detector,
                self.ping_sweep_detector,
                self.dns_anomaly_detector,
            ]

        # 4. Ingestion and Dissection Layer (Phases 2-3)
        self.dissector = PacketDissector()
        self.capture_engine = PacketCaptureEngine()

        # Operational metrics
        self.packets_processed: int = 0
        self.alerts_generated: int = 0
        self.errors: List[Dict[str, Any]] = []

    def process_packet(
        self,
        packet: Any,
        traffic_source: str = "LIVE",
    ) -> PipelineResult:
        """Process a single packet through the entire end-to-end pipeline.

        1. Dissects and normalizes the packet if raw (or consumes NormalizedPacket directly).
        2. Updates traffic flows and statistical aggregates in TrafficAnalyzer.
        3. Evaluates all detection engines with isolated error handling.
        4. Persists any generated DetectionResults into SQLite via AlertManager.
        5. Returns structured PipelineResult containing packet, detections, and alert IDs.
        """
        # Step 1: Normalization
        if isinstance(packet, NormalizedPacket):
            norm_pkt = packet
        else:
            norm_pkt = self.dissector.parse(packet)

        self.packets_processed += 1

        # Step 2: Traffic Analysis & Connection Tracking
        self.traffic_analyzer.process_packet(norm_pkt)

        # Step 3: Detection Engines (with Error Isolation)
        detections: List[DetectionResult] = []
        for detector in self.detectors:
            try:
                results = detector.process_packet(norm_pkt)
                if results:
                    detections.extend(results)
            except Exception as exc:
                det_name = getattr(detector, "__class__", type(detector)).__name__
                logger.error("Detector %s raised error processing packet: %s", det_name, exc)
                self.errors.append({
                    "detector": det_name,
                    "error": str(exc),
                    "packet": norm_pkt,
                })

        # Step 4: Alert Persistence
        alert_ids: List[int] = []
        for detection in detections:
            alert_id = self.alert_manager.save_alert(detection, traffic_source=traffic_source)
            alert_ids.append(alert_id)
            self.alerts_generated += 1

        return PipelineResult(
            packet=norm_pkt,
            detections=detections,
            alert_ids=alert_ids,
        )

    def process_packets(
        self,
        packets: Sequence[Any],
        traffic_source: str = "LIVE",
    ) -> List[PipelineResult]:
        """Process a sequence of packets sequentially through the pipeline."""
        results: List[PipelineResult] = []
        for pkt in packets:
            results.append(self.process_packet(pkt, traffic_source=traffic_source))
        return results

    def process_pcap(
        self,
        filepath: str | Path,
        count: Optional[int] = None,
        traffic_source: str = "LIVE",
    ) -> List[PipelineResult]:
        """Read packets from an offline PCAP file and process each through the pipeline."""
        raw_packets, _ = self.capture_engine.read_pcap(filepath, count=count)
        return self.process_packets(raw_packets, traffic_source=traffic_source)

    def reset(self) -> None:
        """Reset state across traffic analysis, all detectors, and pipeline metrics."""
        self.traffic_analyzer.reset()
        for detector in self.detectors:
            if hasattr(detector, "reset") and callable(detector.reset):
                detector.reset()

        self.packets_processed = 0
        self.alerts_generated = 0
        self.errors.clear()
        logger.debug("NIDSPipeline state reset.")
