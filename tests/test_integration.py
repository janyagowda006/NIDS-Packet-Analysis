"""Phase 12 End-to-End Integration Test Suite.

Validates the complete NIDS pipeline:
Raw / Synthetic Packet
       ↓
Packet Dissector (NormalizedPacket)
       ↓
Traffic Analysis (TrafficAnalyzer)
       ↓
Modular Detectors (PortScan, SynAnomaly, ARPAnomaly, PingSweep, DNSAnomaly)
       ↓
DetectionResult
       ↓
Alert Manager (AlertManager)
       ↓
SQLite Database (nids_events.db)
       ↓
Streamlit Dashboard Presentation Layer
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import List

import pytest
import scapy.all as scapy

from backend.alert import AlertManager, AlertStatus
from backend.analysis.traffic import TrafficAnalyzer
from backend.detection.models import DetectionResult
from backend.parser.models import NormalizedPacket
from backend.pipeline import NIDSPipeline, PipelineResult
from frontend.dashboard import (
    build_alerts_dataframe,
    get_alert_type_dataframe,
    get_severity_dataframe,
    get_status_dataframe,
    get_summary_metrics,
)


@pytest.fixture
def temp_db_path(tmp_path: Path) -> Path:
    """Fixture providing a temporary SQLite database path for isolated integration testing."""
    return tmp_path / "integration_nids.db"


@pytest.fixture
def pipeline(temp_db_path: Path) -> NIDSPipeline:
    """Fixture providing a full NIDSPipeline wired to an isolated temporary database."""
    return NIDSPipeline(db_path=temp_db_path)


# ==============================================================================
# 1. END-TO-END DATAFLOW (RAW SCAPY -> PERSISTED ALERT)
# ==============================================================================

def test_1_end_to_end_port_scan_detection(pipeline: NIDSPipeline):
    """1. Test full pipeline from raw Scapy SYN packets to persisted SQLite alert."""
    # Generate 20 Scapy TCP SYN packets targeting distinct destination ports
    raw_packets = [
        scapy.IP(src="192.168.1.50", dst="192.168.1.1") / scapy.TCP(sport=50000 + i, dport=100 + i, flags="S")
        for i in range(20)
    ]

    # Process all raw packets through the pipeline
    results = pipeline.process_packets(raw_packets)

    assert len(results) == 20
    assert pipeline.packets_processed == 20

    # Ensure normalization occurred
    for res in results:
        assert isinstance(res.packet, NormalizedPacket)
        assert res.packet.protocol == "TCP"
        assert res.packet.src_ip == "192.168.1.50"

    # Traffic analyzer state was updated
    stats = pipeline.traffic_analyzer.get_statistics()
    assert stats.total_packets == 20
    assert "TCP" in stats.protocol_counts

    # Alert was generated and persisted
    assert pipeline.alerts_generated >= 1
    persisted_alerts = pipeline.alert_manager.get_alerts(alert_type="Possible Port Scan")
    assert len(persisted_alerts) >= 1

    alert = persisted_alerts[0]
    assert alert.alert_type == "Possible Port Scan"
    assert alert.severity == "HIGH"
    assert alert.src_ip == "192.168.1.50"
    assert alert.dst_ip is None or alert.dst_ip == "192.168.1.1"
    assert alert.protocol == "TCP"
    assert alert.status == AlertStatus.NEW
    assert isinstance(alert.evidence, dict)
    assert "unique_destination_ports_count" in alert.evidence


# ==============================================================================
# 2. SYN ANOMALY DETECTOR INTEGRATION
# ==============================================================================

def test_2_end_to_end_syn_anomaly_detection(pipeline: NIDSPipeline):
    """2. Test pipeline detects SYN flood rate anomaly and stores full telemetry."""
    # 55 SYN packets from one source in <1s (threshold is 50/sec)
    syn_packets = [
        scapy.IP(src="10.0.0.99", dst="10.0.0.1") / scapy.TCP(sport=40000 + i, dport=80, flags="S")
        for i in range(55)
    ]

    pipeline.process_packets(syn_packets)

    alerts = pipeline.alert_manager.get_alerts(alert_type="Possible SYN Flood / SYN Anomaly")
    assert len(alerts) >= 1

    alert = alerts[0]
    assert alert.severity == "HIGH"
    assert alert.src_ip == "10.0.0.99"
    assert alert.dst_ip == "10.0.0.1"
    assert "observed_syn_count" in alert.evidence or "syn_count" in alert.evidence


# ==============================================================================
# 3. ARP SPOOFING / ANOMALY DETECTOR INTEGRATION
# ==============================================================================

def test_3_end_to_end_arp_anomaly_detection(pipeline: NIDSPipeline):
    """3. Test pipeline detects conflicting ARP IP-to-MAC mapping claiming gateway IP."""
    # First legit ARP reply
    arp1 = scapy.Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(
        op=2,
        hwsrc="00:11:22:33:44:55",
        psrc="192.168.1.1",
        hwdst="66:77:88:99:aa:bb",
        pdst="192.168.1.50",
    )
    # Attacker ARP claiming same IP with different MAC
    arp2 = scapy.Ether(src="de:ad:be:ef:00:01", dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(
        op=2,
        hwsrc="de:ad:be:ef:00:01",
        psrc="192.168.1.1",
        hwdst="66:77:88:99:aa:bb",
        pdst="192.168.1.50",
    )

    pipeline.process_packet(arp1)
    res2 = pipeline.process_packet(arp2)

    assert len(res2.detections) == 1
    assert len(res2.alert_ids) == 1

    alerts = pipeline.alert_manager.get_alerts(alert_type="Possible ARP Spoofing / ARP Mapping Anomaly")
    assert len(alerts) == 1
    assert alerts[0].severity == "CRITICAL"
    assert alerts[0].src_ip == "192.168.1.1"
    assert alerts[0].evidence["previous_mac"] == "00:11:22:33:44:55"
    assert alerts[0].evidence["new_mac"] == "de:ad:be:ef:00:01"


# ==============================================================================
# 4. PING SWEEP DETECTOR INTEGRATION
# ==============================================================================

def test_4_end_to_end_ping_sweep_detection(pipeline: NIDSPipeline):
    """4. Test pipeline detects ICMP Ping Sweep across multiple hosts."""
    # 15 ICMP Echo Requests to distinct targets (threshold is 10)
    icmp_packets = [
        scapy.IP(src="10.10.10.5", dst=f"10.10.10.{100 + i}") / scapy.ICMP(type=8, code=0)
        for i in range(15)
    ]

    pipeline.process_packets(icmp_packets)

    alerts = pipeline.alert_manager.get_alerts(alert_type="Possible Ping Sweep")
    assert len(alerts) >= 1

    alert = alerts[0]
    assert alert.severity == "MEDIUM"
    assert alert.src_ip == "10.10.10.5"
    assert alert.evidence["unique_destination_ips_count"] >= 10


# ==============================================================================
# 5. DNS ANOMALY DETECTOR INTEGRATION
# ==============================================================================

def test_5_end_to_end_dns_anomaly_detection(pipeline: NIDSPipeline):
    """5. Test pipeline detects unusually long DNS query name."""
    # Create DNS query packet exceeding 100 characters
    long_domain = f"{'a' * 45}.{'b' * 45}.{'c' * 15}"  # 107 chars
    dns_pkt = (
        scapy.IP(src="192.168.1.88", dst="8.8.8.8")
        / scapy.UDP(sport=53000, dport=53)
        / scapy.DNS(rd=1, qd=scapy.DNSQR(qname=long_domain))
    )

    res = pipeline.process_packet(dns_pkt)
    assert len(res.detections) >= 1
    assert len(res.alert_ids) >= 1

    alerts = pipeline.alert_manager.get_alerts(alert_type="Possible DNS Anomaly")
    assert len(alerts) >= 1
    assert alerts[0].severity == "LOW"
    assert alerts[0].src_ip == "192.168.1.88"
    assert alerts[0].evidence["observed_query_length"] > 100


# ==============================================================================
# 6. MULTI-DETECTOR COEXISTENCE ON MIXED STREAM
# ==============================================================================

def test_6_multiple_detectors_coexist_without_interference(pipeline: NIDSPipeline):
    """6. Verify multiple detectors process a diverse interleaved stream cleanly."""
    mixed_packets = [
        # Normal HTTP packet (no anomaly)
        scapy.IP(src="10.0.0.1", dst="10.0.0.2") / scapy.TCP(sport=1234, dport=80, flags="PA") / b"GET / HTTP/1.1\r\n\r\n",
        # Normal DNS packet (no anomaly)
        scapy.IP(src="10.0.0.1", dst="8.8.8.8") / scapy.UDP(sport=5300, dport=53) / scapy.DNS(qd=scapy.DNSQR(qname="google.com")),
        # Normal ARP packet (no anomaly)
        scapy.Ether(src="11:22:33:44:55:66") / scapy.ARP(op=1, hwsrc="11:22:33:44:55:66", psrc="10.0.0.1", pdst="10.0.0.2"),
        # Single ICMP Echo (no sweep)
        scapy.IP(src="10.0.0.1", dst="10.0.0.5") / scapy.ICMP(type=8),
    ]

    for pkt in mixed_packets:
        res = pipeline.process_packet(pkt)
        assert isinstance(res.packet, NormalizedPacket)
        assert len(res.detections) == 0  # Zero false positives on benign packets

    assert pipeline.packets_processed == 4
    assert pipeline.alerts_generated == 0


# ==============================================================================
# 7. ERROR ISOLATION ACROSS DETECTORS
# ==============================================================================

class BrokenFaultyDetector:
    """Mock detector intentionally raising exceptions to test pipeline error isolation."""

    def process_packet(self, packet: NormalizedPacket):
        raise RuntimeError("Intentional detector crash simulation.")

    def reset(self):
        pass


def test_7_error_isolation_does_not_break_other_detectors(temp_db_path: Path):
    """7. Verify a crash in one detector does not prevent other detectors from functioning."""
    pipeline = NIDSPipeline(db_path=temp_db_path)

    # Insert broken detector at the head of the detector chain
    pipeline.detectors.insert(0, BrokenFaultyDetector())

    # Send a port scan packet stream
    raw_packets = [
        scapy.IP(src="192.168.1.50", dst="192.168.1.1") / scapy.TCP(sport=50000 + i, dport=100 + i, flags="S")
        for i in range(20)
    ]

    pipeline.process_packets(raw_packets)

    # Fault was recorded
    assert len(pipeline.errors) == 20
    assert pipeline.errors[0]["detector"] == "BrokenFaultyDetector"
    assert "Intentional detector crash" in pipeline.errors[0]["error"]

    # Despite the broken detector, PortScanDetector still ran and detected the attack!
    alerts = pipeline.alert_manager.get_alerts(alert_type="Possible Port Scan")
    assert len(alerts) >= 1


# ==============================================================================
# 8. COOLDOWN & DUPLICATE ALERT CONTROL
# ==============================================================================

def test_8_cooldown_prevents_duplicate_alert_flooding(pipeline: NIDSPipeline):
    """8. Verify repeated attack packets respect detector cooldown and avoid duplicate alert spam."""
    # First burst triggering port scan alert
    burst_1 = [
        scapy.IP(src="192.168.1.77", dst="192.168.1.1") / scapy.TCP(sport=40000 + i, dport=100 + i, flags="S")
        for i in range(20)
    ]
    pipeline.process_packets(burst_1)
    initial_alerts = pipeline.alerts_generated
    assert initial_alerts > 0

    # Second burst immediately after (<10s cooldown)
    burst_2 = [
        scapy.IP(src="192.168.1.77", dst="192.168.1.1") / scapy.TCP(sport=40020 + i, dport=200 + i, flags="S")
        for i in range(10)
    ]
    pipeline.process_packets(burst_2)

    # No duplicate alert created during cooldown
    assert pipeline.alerts_generated == initial_alerts


# ==============================================================================
# 9. DASHBOARD INTEGRATION SMOKE TEST
# ==============================================================================

def test_9_dashboard_reflects_pipeline_persisted_alerts(pipeline: NIDSPipeline):
    """9. Verify pipeline-generated alerts are accurately consumed by the Streamlit dashboard presentation layer."""
    # Inject one port scan alert and one ARP alert through the pipeline
    p1 = [
        scapy.IP(src="192.168.1.99", dst="192.168.1.1") / scapy.TCP(sport=30000 + i, dport=80 + i, flags="S")
        for i in range(20)
    ]
    pipeline.process_packets(p1)

    # Directly check dashboard data-preparation functions using the pipeline's alert manager
    metrics = get_summary_metrics(pipeline.alert_manager)
    assert metrics["total"] >= 1
    assert metrics["new"] >= 1

    df_sev = get_severity_dataframe(pipeline.alert_manager)
    assert not df_sev.empty
    assert "HIGH" in df_sev["Severity"].values

    df_types = get_alert_type_dataframe(pipeline.alert_manager)
    assert not df_types.empty
    assert "Possible Port Scan" in df_types["Alert Type"].values

    df_status = get_status_dataframe(pipeline.alert_manager)
    assert not df_status.empty
    assert AlertStatus.NEW in df_status["Status"].values

    # Test status triage from dashboard
    alerts = pipeline.alert_manager.get_alerts()
    target_alert = alerts[0]
    success = pipeline.alert_manager.update_status(target_alert.id, AlertStatus.RESOLVED)
    assert success is True

    updated_metrics = get_summary_metrics(pipeline.alert_manager)
    assert updated_metrics["resolved"] == 1


# ==============================================================================
# 10. PIPELINE RESET FUNCTIONALITY
# ==============================================================================

def test_10_pipeline_reset_clears_state(pipeline: NIDSPipeline):
    """10. Verify pipeline reset clears counters, traffic analytics, and detector sliding windows."""
    packets = [
        scapy.IP(src="10.0.0.1", dst="10.0.0.2") / scapy.TCP(sport=1000, dport=80, flags="S"),
        scapy.IP(src="10.0.0.1", dst="10.0.0.2") / scapy.TCP(sport=1001, dport=80, flags="S"),
    ]
    pipeline.process_packets(packets)
    assert pipeline.packets_processed == 2
    assert pipeline.traffic_analyzer.get_statistics().total_packets == 2

    # Reset
    pipeline.reset()
    assert pipeline.packets_processed == 0
    assert pipeline.alerts_generated == 0
    assert len(pipeline.errors) == 0
    assert pipeline.traffic_analyzer.get_statistics().total_packets == 0
