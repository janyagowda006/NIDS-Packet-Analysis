"""Controlled Attack Simulation Lab & One-Click Demo Workflow (Phase 14B & 14D).

Constructs controlled in-memory Scapy packets and routes them through the SAME
production NIDSPipeline (PacketDissector -> TrafficAnalyzer -> 5 Detection Engines ->
AlertManager -> SQLite) tagged with `traffic_source='SIMULATED'`.

Never transmits packets onto any external network and never bypasses detectors by
inserting synthetic alerts directly into SQLite.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from backend.alert import AlertManager, TrafficSource
from backend.detection.models import DetectionResult
from backend.pipeline.engine import NIDSPipeline, PipelineResult

logger = logging.getLogger(__name__)


def _scapy():
    """Lazy-load Scapy only when constructing packets to keep UI/CLI imports fast."""
    import scapy.all as scapy

    return scapy


@dataclass
class SimulationStepResult:
    """Actual pipeline output and validation verdict for a single simulated scenario."""

    scenario_key: str
    title: str
    expected_rule: Optional[str]
    expect_alert: bool
    traffic_source: str
    packets_generated: int
    packet_summaries: List[str]
    triggered_rules: List[str]
    detections: List[DetectionResult]
    alert_ids: List[int]
    passed: bool
    status_label: str  # "PASS" or "FAIL"
    notes: str = ""
    duration_ms: float = 0.0


@dataclass
class DemoRunReport:
    """Aggregated report across all steps executed during Run Full Demo / Run All Tests."""

    started_at: float
    completed_at: float
    total_packets_generated: int
    total_alerts_saved: int
    steps: List[SimulationStepResult] = field(default_factory=list)

    @property
    def passed_count(self) -> int:
        return sum(1 for step in self.steps if step.passed)

    @property
    def total_steps(self) -> int:
        return len(self.steps)

    @property
    def all_passed(self) -> bool:
        return len(self.steps) > 0 and all(step.passed for step in self.steps)


class AttackSimulationLab:
    """Produces deterministic Scapy test packets and runs them through NIDSPipeline."""

    def __init__(
        self,
        db_path: Optional[str | Path] = None,
        config_path: Optional[str | Path] = None,
        alert_manager: Optional[AlertManager] = None,
        pipeline: Optional[NIDSPipeline] = None,
    ) -> None:
        self.db_path = db_path
        self.config_path = config_path
        self.pipeline = pipeline or NIDSPipeline(
            config_path=config_path,
            db_path=db_path,
            alert_manager=alert_manager,
        )

    @property
    def alert_manager(self) -> AlertManager:
        return self.pipeline.alert_manager

    # --------------------------------------------------------------------------
    # Scapy Packet Constructors (In-Memory Only — No Wire Transmission)
    # --------------------------------------------------------------------------
    @staticmethod
    def build_normal_traffic_packets(base_time: Optional[float] = None) -> List[Any]:
        """Construct benign ICMP, complete TCP 3-way handshake + HTTP, and short DNS packets."""
        scapy = _scapy()
        t0 = base_time if base_time is not None else time.time()
        pkts = [
            # Single ICMP Echo Request & Reply
            scapy.Ether(src="02:00:00:00:01:10", dst="02:00:00:00:02:20")
            / scapy.IP(src="192.168.100.10", dst="192.168.100.20")
            / scapy.ICMP(type=8, code=0),
            scapy.Ether(src="02:00:00:00:02:20", dst="02:00:00:00:01:10")
            / scapy.IP(src="192.168.100.20", dst="192.168.100.10")
            / scapy.ICMP(type=0, code=0),
            # Completed TCP 3-way handshake + HTTP GET + FIN
            scapy.Ether(src="02:00:00:00:01:10", dst="02:00:00:00:02:20")
            / scapy.IP(src="192.168.100.10", dst="192.168.100.20")
            / scapy.TCP(sport=42001, dport=80, flags="S"),
            scapy.Ether(src="02:00:00:00:02:20", dst="02:00:00:00:01:10")
            / scapy.IP(src="192.168.100.20", dst="192.168.100.10")
            / scapy.TCP(sport=80, dport=42001, flags="SA"),
            scapy.Ether(src="02:00:00:00:01:10", dst="02:00:00:00:02:20")
            / scapy.IP(src="192.168.100.10", dst="192.168.100.20")
            / scapy.TCP(sport=42001, dport=80, flags="A"),
            scapy.Ether(src="02:00:00:00:01:10", dst="02:00:00:00:02:20")
            / scapy.IP(src="192.168.100.10", dst="192.168.100.20")
            / scapy.TCP(sport=42001, dport=80, flags="PA")
            / scapy.Raw(b"GET /index.html HTTP/1.1\r\nHost: server.lab.local\r\n\r\n"),
            scapy.Ether(src="02:00:00:00:01:10", dst="02:00:00:00:02:20")
            / scapy.IP(src="192.168.100.10", dst="192.168.100.20")
            / scapy.TCP(sport=42001, dport=80, flags="FA"),
            # Normal short DNS query
            scapy.Ether(src="02:00:00:00:01:10", dst="02:00:00:00:02:20")
            / scapy.IP(src="192.168.100.10", dst="192.168.100.53")
            / scapy.UDP(sport=53100, dport=53)
            / scapy.DNS(rd=1, qd=scapy.DNSQR(qname="portal.lab.local", qtype="A")),
        ]
        for idx, pkt in enumerate(pkts):
            pkt.time = t0 + (idx * 0.01)
        return pkts

    @staticmethod
    def build_port_scan_packets(base_time: Optional[float] = None) -> List[Any]:
        """Construct 21 TCP SYN packets targeting unique ports 20..40 on 192.168.100.20."""
        scapy = _scapy()
        t0 = base_time if base_time is not None else time.time()
        pkts = []
        for i in range(21):
            pkt = (
                scapy.Ether(src="02:00:00:00:01:01", dst="02:00:00:00:02:20")
                / scapy.IP(src="192.168.100.101", dst="192.168.100.20")
                / scapy.TCP(sport=51000 + i, dport=20 + i, flags="S")
            )
            pkt.time = t0 + (i * 0.01)
            pkts.append(pkt)
        return pkts

    @staticmethod
    def build_syn_anomaly_packets(base_time: Optional[float] = None) -> List[Any]:
        """Construct 55 half-open TCP SYN packets to trigger rate & incomplete-ratio checks."""
        scapy = _scapy()
        t0 = base_time if base_time is not None else time.time()
        pkts = []
        for i in range(55):
            pkt = (
                scapy.Ether(src="02:00:00:00:01:02", dst="02:00:00:00:02:20")
                / scapy.IP(src="192.168.100.102", dst="192.168.100.20")
                / scapy.TCP(sport=45000 + i, dport=80, flags="S")
            )
            pkt.time = t0 + (i * 0.005)
            pkts.append(pkt)
        return pkts

    @staticmethod
    def build_arp_anomaly_packets(base_time: Optional[float] = None) -> List[Any]:
        """Construct legitimate gateway ARP reply followed by a conflicting MAC claim."""
        scapy = _scapy()
        t0 = base_time if base_time is not None else time.time()
        legit = (
            scapy.Ether(src="02:00:00:aa:00:01", dst="ff:ff:ff:ff:ff:ff")
            / scapy.ARP(
                op=2,
                hwsrc="02:00:00:aa:00:01",
                psrc="192.168.100.1",
                hwdst="02:00:00:00:02:20",
                pdst="192.168.100.20",
            )
        )
        legit.time = t0

        spoofed = (
            scapy.Ether(src="02:00:00:bb:00:99", dst="ff:ff:ff:ff:ff:ff")
            / scapy.ARP(
                op=2,
                hwsrc="02:00:00:bb:00:99",
                psrc="192.168.100.1",
                hwdst="02:00:00:00:02:20",
                pdst="192.168.100.20",
            )
        )
        spoofed.time = t0 + 0.05
        return [legit, spoofed]

    @staticmethod
    def build_ping_sweep_packets(base_time: Optional[float] = None) -> List[Any]:
        """Construct 15 ICMP Echo Requests targeting 15 distinct subnet hosts."""
        scapy = _scapy()
        t0 = base_time if base_time is not None else time.time()
        pkts = []
        for i in range(15):
            pkt = (
                scapy.Ether(src="02:00:00:00:01:03", dst="02:00:00:00:02:20")
                / scapy.IP(src="192.168.100.103", dst=f"192.168.100.{10 + i}")
                / scapy.ICMP(type=8, code=0)
            )
            pkt.time = t0 + (i * 0.02)
            pkts.append(pkt)
        return pkts

    @staticmethod
    def build_dns_anomaly_packets(base_time: Optional[float] = None) -> List[Any]:
        """Construct DNS query containing an oversized tunneling-like domain & label."""
        scapy = _scapy()
        t0 = base_time if base_time is not None else time.time()
        long_domain = f"exfil-chunk-01-{'x' * 95}.lab.local"
        pkt = (
            scapy.Ether(src="02:00:00:00:01:04", dst="02:00:00:00:02:20")
            / scapy.IP(src="192.168.100.104", dst="192.168.100.53")
            / scapy.UDP(sport=53535, dport=53)
            / scapy.DNS(rd=1, qd=scapy.DNSQR(qname=long_domain, qtype="A"))
        )
        pkt.time = t0
        return [pkt]

    # --------------------------------------------------------------------------
    # Scenario Execution via Production NIDSPipeline
    # --------------------------------------------------------------------------
    def _execute_scenario(
        self,
        scenario_key: str,
        title: str,
        packets: Sequence[Any],
        expected_rule: Optional[str],
        expect_alert: bool,
    ) -> SimulationStepResult:
        start_wall = time.perf_counter()
        results: List[PipelineResult] = self.pipeline.process_packets(
            packets,
            traffic_source=TrafficSource.SIMULATED,
        )
        elapsed_ms = (time.perf_counter() - start_wall) * 1000.0

        detections: List[DetectionResult] = []
        alert_ids: List[int] = []
        for res in results:
            if res.detections:
                detections.extend(res.detections)
            if res.alert_ids:
                alert_ids.extend(res.alert_ids)

        triggered_rules = sorted({d.rule_name for d in detections})

        if expect_alert:
            passed = (expected_rule in triggered_rules) if expected_rule else (len(detections) > 0)
            notes = (
                f"Detected expected rule '{expected_rule}' with {len(alert_ids)} alert(s) persisted as SIMULATED."
                if passed
                else f"Expected rule '{expected_rule}' did not trigger (triggered={triggered_rules or 'none'}; check cooldown or thresholds)."
            )
        else:
            passed = len(detections) == 0
            notes = (
                "No unexpected alerts generated on benign traffic (0 false positives)."
                if passed
                else f"Unexpected alert(s) triggered on benign traffic: {triggered_rules}"
            )

        summaries = [pkt.summary() for pkt in packets[:8]]
        if len(packets) > 8:
            summaries.append(f"... (+{len(packets) - 8} more identical pattern packets)")

        return SimulationStepResult(
            scenario_key=scenario_key,
            title=title,
            expected_rule=expected_rule,
            expect_alert=expect_alert,
            traffic_source=TrafficSource.SIMULATED,
            packets_generated=len(packets),
            packet_summaries=summaries,
            triggered_rules=triggered_rules,
            detections=detections,
            alert_ids=alert_ids,
            passed=passed,
            status_label="PASS" if passed else "FAIL",
            notes=notes,
            duration_ms=round(elapsed_ms, 2),
        )

    def simulate_normal_traffic(self) -> SimulationStepResult:
        return self._execute_scenario(
            scenario_key="normal_traffic",
            title="Normal Background Traffic",
            packets=self.build_normal_traffic_packets(),
            expected_rule=None,
            expect_alert=False,
        )

    def simulate_port_scan(self) -> SimulationStepResult:
        return self._execute_scenario(
            scenario_key="port_scan",
            title="TCP Port Scan Simulation",
            packets=self.build_port_scan_packets(),
            expected_rule="port_scan",
            expect_alert=True,
        )

    def simulate_syn_anomaly(self) -> SimulationStepResult:
        return self._execute_scenario(
            scenario_key="syn_anomaly",
            title="TCP SYN Anomaly Simulation",
            packets=self.build_syn_anomaly_packets(),
            expected_rule="syn_anomaly",
            expect_alert=True,
        )

    def simulate_arp_anomaly(self) -> SimulationStepResult:
        return self._execute_scenario(
            scenario_key="arp_anomaly",
            title="ARP Mapping Anomaly Simulation",
            packets=self.build_arp_anomaly_packets(),
            expected_rule="arp_spoofing",
            expect_alert=True,
        )

    def simulate_ping_sweep(self) -> SimulationStepResult:
        return self._execute_scenario(
            scenario_key="ping_sweep",
            title="ICMP Ping Sweep Simulation",
            packets=self.build_ping_sweep_packets(),
            expected_rule="ping_sweep",
            expect_alert=True,
        )

    def simulate_dns_anomaly(self) -> SimulationStepResult:
        return self._execute_scenario(
            scenario_key="dns_anomaly",
            title="DNS Anomaly Simulation",
            packets=self.build_dns_anomaly_packets(),
            expected_rule="dns_anomaly",
            expect_alert=True,
        )

    def run_all_detection_tests(self, reset_pipeline: bool = True) -> DemoRunReport:
        """Execute all five attack simulation tests sequentially through NIDSPipeline."""
        started = time.time()
        if reset_pipeline:
            self.pipeline.reset()

        steps = [
            self.simulate_port_scan(),
            self.simulate_syn_anomaly(),
            self.simulate_arp_anomaly(),
            self.simulate_ping_sweep(),
            self.simulate_dns_anomaly(),
        ]
        return DemoRunReport(
            started_at=started,
            completed_at=time.time(),
            total_packets_generated=sum(s.packets_generated for s in steps),
            total_alerts_saved=sum(len(s.alert_ids) for s in steps),
            steps=steps,
        )

    def run_full_demo(self, reset_pipeline: bool = True) -> DemoRunReport:
        """One-click demonstration workflow (Phase 14D):

        1. Generate normal traffic (0 alerts expected).
        2. Simulate TCP port scan.
        3. Simulate TCP SYN anomaly.
        4. Simulate ARP mapping anomaly.
        5. Simulate ICMP ping sweep.
        6. Simulate DNS anomaly.
        """
        started = time.time()
        if reset_pipeline:
            self.pipeline.reset()

        steps = [
            self.simulate_normal_traffic(),
            self.simulate_port_scan(),
            self.simulate_syn_anomaly(),
            self.simulate_arp_anomaly(),
            self.simulate_ping_sweep(),
            self.simulate_dns_anomaly(),
        ]
        return DemoRunReport(
            started_at=started,
            completed_at=time.time(),
            total_packets_generated=sum(s.packets_generated for s in steps),
            total_alerts_saved=sum(len(s.alert_ids) for s in steps),
            steps=steps,
        )

    def clear_demo_data(self) -> int:
        """Remove ONLY SIMULATED alerts from SQLite, preserving real LIVE capture alerts."""
        self.pipeline.reset()
        return self.alert_manager.clear_simulated_alerts()
