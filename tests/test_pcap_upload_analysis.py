"""Automated Test Suite for PCAP / PCAPNG File Upload & Offline Packet Analysis.

Tests:
- Valid .pcap and .pcapng file analysis via production NIDSPipeline
- Normal traffic baseline (0 false positives)
- All five detection engines (Port Scan, SYN Anomaly, ARP Spoofing, Ping Sweep, DNS Anomaly)
- Empty, malformed, unsupported, and oversized files
- Configurable packet-count and file-size limits
- Duplicate reprocessing protection (SHA-256 cache)
- SQLite persistence and traffic-source ('PCAP') isolation from 'LIVE' and 'SIMULATED'
- Safe clearing of PCAP alerts without deleting LIVE or SIMULATED alerts
- Streamlit dashboard PCAP File Analysis workspace rendering
"""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path
from typing import List, Sequence

import pytest
import scapy.all as scapy
from streamlit.testing.v1 import AppTest

from backend.alert import AlertManager, TrafficSource
from backend.capture.sniffer import PCAPReadError
from backend.detection.models import DetectionResult
from backend.pipeline import (
    PCAPAnalysisReport,
    PCAPFileAnalyzer,
    PCAPValidationError,
)


def _packets_to_pcap_bytes(packets: Sequence[scapy.Packet], use_pcapng: bool = False) -> bytes:
    """Serialize Scapy packets to raw .pcap or .pcapng bytes safely via temporary file."""
    suffix = ".pcapng" if use_pcapng else ".pcap"
    fd, tmp_name = tempfile.mkstemp(suffix=suffix)
    os.close(fd)
    try:
        if use_pcapng:
            scapy.wrpcapng(tmp_name, list(packets))
        else:
            scapy.wrpcap(tmp_name, list(packets))
        return Path(tmp_name).read_bytes()
    finally:
        Path(tmp_name).unlink(missing_ok=True)


@pytest.fixture
def temp_db(tmp_path: Path) -> Path:
    return tmp_path / "pcap_test.db"


@pytest.fixture
def analyzer(temp_db: Path) -> PCAPFileAnalyzer:
    return PCAPFileAnalyzer(db_path=temp_db)


# ==============================================================================
# 1. VALID PCAP & PCAPNG UPLOAD + NORMAL TRAFFIC BASELINE
# ==============================================================================

def test_valid_pcap_and_normal_traffic_zero_false_positives(analyzer: PCAPFileAnalyzer):
    """Verify valid .pcap normal traffic parses cleanly with 0 false positives."""
    t0 = time.time()
    normal_packets = [
        scapy.Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
        / scapy.IP(src="192.168.10.10", dst="192.168.10.20")
        / scapy.ICMP(type=8, code=0),
        scapy.Ether(src="66:77:88:99:aa:bb", dst="00:11:22:33:44:55")
        / scapy.IP(src="192.168.10.20", dst="192.168.10.10")
        / scapy.ICMP(type=0, code=0),
        scapy.Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
        / scapy.IP(src="192.168.10.10", dst="192.168.10.20")
        / scapy.TCP(sport=41000, dport=80, flags="S"),
        scapy.Ether(src="66:77:88:99:aa:bb", dst="00:11:22:33:44:55")
        / scapy.IP(src="192.168.10.20", dst="192.168.10.10")
        / scapy.TCP(sport=80, dport=41000, flags="SA"),
        scapy.Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
        / scapy.IP(src="192.168.10.10", dst="192.168.10.20")
        / scapy.TCP(sport=41000, dport=80, flags="A"),
        scapy.Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
        / scapy.IP(src="192.168.10.10", dst="192.168.10.53")
        / scapy.UDP(sport=52000, dport=53)
        / scapy.DNS(rd=1, qd=scapy.DNSQR(qname="intranet.local", qtype="A")),
    ]
    for idx, p in enumerate(normal_packets):
        p.time = t0 + idx * 0.01

    raw_bytes = _packets_to_pcap_bytes(normal_packets, use_pcapng=False)
    progress_calls = []
    report = analyzer.analyze_bytes(
        "normal_baseline.pcap",
        raw_bytes,
        progress_callback=lambda done, cap: progress_calls.append((done, cap)),
    )

    assert isinstance(report, PCAPAnalysisReport)
    assert report.filename == "normal_baseline.pcap"
    assert report.traffic_source == TrafficSource.PCAP
    assert report.total_packets == 6
    assert report.suspicious_packets == 0
    assert report.alerts_generated == 0
    assert report.detected_attack_types == []
    assert report.protocol_counts.get("ICMP") == 2
    assert report.protocol_counts.get("TCP") == 3
    assert report.protocol_counts.get("DNS") == 1
    assert len(progress_calls) >= 1
    assert analyzer.alert_manager.get_alert_count() == 0


def test_valid_pcapng_upload_supported(analyzer: PCAPFileAnalyzer):
    """Verify valid .pcapng files parse and trigger detections identically to .pcap."""
    t0 = time.time()
    packets = [
        scapy.Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
        / scapy.IP(src="10.0.1.50", dst=f"10.0.1.{100 + i}")
        / scapy.ICMP(type=8, code=0)
        for i in range(12)
    ]
    for idx, p in enumerate(packets):
        p.time = t0 + idx * 0.01

    pcapng_bytes = _packets_to_pcap_bytes(packets, use_pcapng=True)
    report = analyzer.analyze_bytes("capture_ng.pcapng", pcapng_bytes)

    assert report.filename == "capture_ng.pcapng"
    assert report.traffic_source == TrafficSource.PCAP
    assert report.total_packets == 12
    assert report.alerts_generated >= 1
    assert "Possible Ping Sweep" in report.detected_attack_types


# ==============================================================================
# 2. ALL FIVE DETECTION SCENARIOS FROM PCAP FILES
# ==============================================================================

def test_pcap_detects_all_five_attack_scenarios(temp_db: Path):
    """Verify Port Scan, SYN Anomaly, ARP Spoofing, Ping Sweep, and DNS Anomaly via PCAP uploads."""
    t0 = time.time()

    # 1) Port Scan
    port_scan_pkts = [
        scapy.Ether() / scapy.IP(src="192.168.50.10", dst="192.168.50.20") / scapy.TCP(sport=40000 + i, dport=20 + i, flags="S")
        for i in range(21)
    ]
    for idx, p in enumerate(port_scan_pkts):
        p.time = t0 + idx * 0.01

    # 2) SYN Anomaly (55 SYNs to port 80)
    syn_pkts = [
        scapy.Ether() / scapy.IP(src="192.168.50.11", dst="192.168.50.20") / scapy.TCP(sport=45000 + i, dport=80, flags="S")
        for i in range(55)
    ]
    for idx, p in enumerate(syn_pkts):
        p.time = t0 + idx * 0.005

    # 3) ARP Spoofing
    arp1 = scapy.Ether(src="00:aa:bb:cc:dd:01", dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(
        op=2, hwsrc="00:aa:bb:cc:dd:01", psrc="192.168.50.1", hwdst="ff:ff:ff:ff:ff:ff", pdst="192.168.50.20"
    )
    arp2 = scapy.Ether(src="00:aa:bb:cc:dd:99", dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(
        op=2, hwsrc="00:aa:bb:cc:dd:99", psrc="192.168.50.1", hwdst="ff:ff:ff:ff:ff:ff", pdst="192.168.50.20"
    )
    arp1.time = t0
    arp2.time = t0 + 0.05

    # 4) Ping Sweep
    ping_pkts = [
        scapy.Ether() / scapy.IP(src="192.168.50.12", dst=f"192.168.50.{100 + i}") / scapy.ICMP(type=8, code=0)
        for i in range(15)
    ]
    for idx, p in enumerate(ping_pkts):
        p.time = t0 + idx * 0.01

    # 5) DNS Anomaly
    long_domain = f"exfil-{'a' * 95}.corp.local"
    dns_pkt = scapy.Ether() / scapy.IP(src="192.168.50.13", dst="192.168.50.53") / scapy.UDP(sport=53535, dport=53) / scapy.DNS(
        rd=1, qd=scapy.DNSQR(qname=long_domain, qtype="A")
    )
    dns_pkt.time = t0

    cases = [
        ("port_scan.pcap", port_scan_pkts, "port_scan", "Possible Port Scan", "HIGH"),
        ("syn_flood.pcap", syn_pkts, "syn_anomaly", "Possible SYN Flood / SYN Anomaly", "HIGH"),
        ("arp_spoof.pcap", [arp1, arp2], "arp_spoofing", "Possible ARP Spoofing / ARP Mapping Anomaly", "CRITICAL"),
        ("ping_sweep.pcap", ping_pkts, "ping_sweep", "Possible Ping Sweep", "MEDIUM"),
        ("dns_exfil.pcap", [dns_pkt], "dns_anomaly", "Possible DNS Anomaly", "LOW"),
    ]

    analyzer = PCAPFileAnalyzer(db_path=temp_db)
    for fname, pkts, expected_rule, expected_type, expected_sev in cases:
        raw = _packets_to_pcap_bytes(pkts)
        rep = analyzer.analyze_bytes(fname, raw)
        assert rep.total_packets == len(pkts)
        assert rep.suspicious_packets >= 1
        assert rep.alerts_generated >= 1
        assert any(d.rule_name == expected_rule for d in rep.detections), f"{fname} missed {expected_rule}"
        assert expected_type in rep.detected_attack_types
        assert rep.severity_counts.get(expected_sev, 0) >= 1

    stored_pcap = analyzer.alert_manager.get_alerts(traffic_source=TrafficSource.PCAP)
    assert len(stored_pcap) >= 5
    stored_types = {a.alert_type for a in stored_pcap}
    assert "Possible Port Scan" in stored_types
    assert "Possible SYN Flood / SYN Anomaly" in stored_types
    assert "Possible ARP Spoofing / ARP Mapping Anomaly" in stored_types
    assert "Possible Ping Sweep" in stored_types
    assert "Possible DNS Anomaly" in stored_types


# ==============================================================================
# 3. EMPTY, MALFORMED, UNSUPPORTED, OVERSIZED & DUPLICATE HANDLING
# ==============================================================================

def test_empty_malformed_and_unsupported_uploads_handled_safely(analyzer: PCAPFileAnalyzer):
    """Verify unsupported extensions, 0-byte uploads, 0-packet captures, and corrupt data raise safe errors."""
    # Unsupported extension (never executed)
    with pytest.raises(PCAPValidationError, match="Unsupported file type"):
        analyzer.analyze_bytes("malware_payload.exe", b"MZ\x90\x00not_a_pcap")

    with pytest.raises(PCAPValidationError, match="Unsupported file type"):
        analyzer.analyze_bytes("script.py", b"import os; os.system('echo pwn')")

    # 0-byte upload
    with pytest.raises(PCAPValidationError, match="empty"):
        analyzer.analyze_bytes("empty.pcap", b"")

    # Malformed bytes inside .pcap
    with pytest.raises(PCAPReadError):
        analyzer.analyze_bytes("corrupt.pcap", b"not a valid libpcap binary header at all 1234567890")

    # Valid PCAP global header with 0 packets
    empty_pcap_header_only = _packets_to_pcap_bytes([])
    with pytest.raises(PCAPValidationError, match="0 readable packets"):
        analyzer.analyze_bytes("zero_packets.pcap", empty_pcap_header_only)

    assert analyzer.alert_manager.get_alert_count() == 0


def test_file_size_and_packet_count_limits(temp_db: Path):
    """Verify configurable file-size and packet-count caps are strictly enforced."""
    packets = [
        scapy.Ether() / scapy.IP(src="10.1.1.1", dst="10.1.1.2") / scapy.TCP(sport=1000 + i, dport=80, flags="S")
        for i in range(15)
    ]
    raw = _packets_to_pcap_bytes(packets)

    # Enforce strict tiny file-size limit (e.g. 0.0001 MB = ~104 bytes)
    size_limited = PCAPFileAnalyzer(db_path=temp_db, max_file_size_mb=0.0001)
    with pytest.raises(PCAPValidationError, match="exceeds the configured size limit"):
        size_limited.analyze_bytes("too_big.pcap", raw)

    # Enforce packet-count limit (truncate at 5 packets out of 15)
    pkt_limited = PCAPFileAnalyzer(db_path=temp_db, max_packet_count=5)
    report = pkt_limited.analyze_bytes("capped.pcap", raw)
    assert report.total_packets == 5
    assert report.truncated_at_limit is True
    assert report.max_packet_limit == 5

    # Invalid packet cap <= 0 rejected
    with pytest.raises(PCAPValidationError, match="packet limit"):
        pkt_limited.analyze_bytes("bad_limit.pcap", raw, max_packets=0, skip_duplicate=False)


def test_duplicate_upload_prevents_double_persistence(analyzer: PCAPFileAnalyzer):
    """Verify accidental repeated click on identical PCAP bytes does not insert duplicate alerts."""
    t0 = time.time()
    pkts = [
        scapy.Ether() / scapy.IP(src="172.16.0.5", dst=f"172.16.0.{10 + i}") / scapy.ICMP(type=8)
        for i in range(12)
    ]
    for idx, p in enumerate(pkts):
        p.time = t0 + idx * 0.01
    raw = _packets_to_pcap_bytes(pkts)

    first = analyzer.analyze_bytes("sweep.pcap", raw)
    assert first.duplicate_skipped is False
    initial_db_count = analyzer.alert_manager.get_alert_count(traffic_source=TrafficSource.PCAP)
    assert initial_db_count >= 1

    # Immediate second click with same bytes
    second = analyzer.analyze_bytes("sweep.pcap", raw, skip_duplicate=True)
    assert second.duplicate_skipped is True
    assert second.file_hash == first.file_hash
    assert analyzer.alert_manager.get_alert_count(traffic_source=TrafficSource.PCAP) == initial_db_count


# ==============================================================================
# 4. PERSISTENCE, ISOLATION & SAFE CLEARING OF PCAP ALERTS
# ==============================================================================

def test_traffic_source_isolation_and_safe_clear_pcap_only(temp_db: Path):
    """Verify clearing PCAP alerts deletes ONLY PCAP alerts and keeps LIVE & SIMULATED untouched."""
    mgr = AlertManager(db_path=temp_db)
    mgr.save_alert(
        DetectionResult(
            rule_name="port_scan",
            alert_type="Possible Port Scan",
            severity="HIGH",
            src_ip="10.0.0.10",
            detection_reason="Real live capture scan",
        ),
        traffic_source=TrafficSource.LIVE,
    )
    mgr.save_alert(
        DetectionResult(
            rule_name="syn_anomaly",
            alert_type="Possible SYN Flood / SYN Anomaly",
            severity="HIGH",
            src_ip="192.168.100.102",
            detection_reason="Simulated lab flood",
        ),
        traffic_source=TrafficSource.SIMULATED,
    )

    analyzer = PCAPFileAnalyzer(db_path=temp_db, alert_manager=mgr)
    long_domain = f"exfil-{'z' * 95}.lab.local"
    dns_pkt = scapy.Ether() / scapy.IP(src="10.9.9.9", dst="10.9.9.53") / scapy.UDP(sport=53000, dport=53) / scapy.DNS(
        rd=1, qd=scapy.DNSQR(qname=long_domain)
    )
    pcap_bytes = _packets_to_pcap_bytes([dns_pkt])
    report = analyzer.analyze_bytes("offline_dns.pcap", pcap_bytes)
    assert report.alerts_generated >= 1

    # Verify independent source counts before clearing
    counts = mgr.get_traffic_source_counts()
    assert counts[TrafficSource.LIVE] == 1
    assert counts[TrafficSource.SIMULATED] == 1
    assert counts[TrafficSource.PCAP] == report.alerts_generated

    # Clear ONLY PCAP alerts
    cleared = analyzer.clear_pcap_alerts()
    assert cleared == report.alerts_generated
    assert mgr.get_alert_count(traffic_source=TrafficSource.PCAP) == 0
    assert mgr.get_alert_count(traffic_source=TrafficSource.LIVE) == 1
    assert mgr.get_alert_count(traffic_source=TrafficSource.SIMULATED) == 1

    # Also verify clear_simulated_alerts does not delete LIVE or PCAP
    analyzer.analyze_bytes("offline_dns.pcap", pcap_bytes, skip_duplicate=False)
    assert mgr.get_alert_count(traffic_source=TrafficSource.PCAP) >= 1
    mgr.clear_simulated_alerts()
    assert mgr.get_alert_count(traffic_source=TrafficSource.SIMULATED) == 0
    assert mgr.get_alert_count(traffic_source=TrafficSource.LIVE) == 1
    assert mgr.get_alert_count(traffic_source=TrafficSource.PCAP) >= 1


# ==============================================================================
# 5. DASHBOARD PCAP VIEW RENDERING
# ==============================================================================

def test_dashboard_pcap_view_renders_cleanly(temp_db: Path, monkeypatch):
    """Verify Streamlit PCAP File Analysis workspace and PCAP origin filters render without error."""
    mgr = AlertManager(db_path=temp_db)
    mgr.save_alert(
        DetectionResult(
            rule_name="arp_spoofing",
            alert_type="Possible ARP Spoofing / ARP Mapping Anomaly",
            severity="CRITICAL",
            src_ip="192.168.1.1",
            protocol="ARP",
            detection_reason="Uploaded pcap ARP conflict",
        ),
        traffic_source=TrafficSource.PCAP,
    )

    monkeypatch.setenv("NIDS_DB_PATH", str(temp_db))
    app_path = str(Path(__file__).resolve().parent.parent / "frontend" / "dashboard.py")
    at = AppTest.from_file(app_path, default_timeout=30)
    at.run()
    assert not at.exception

    # Switch to PCAP File Analysis view
    nav = [r for r in at.radio if r.key == "nids_workspace_view"]
    assert len(nav) == 1
    assert "📁 PCAP File Analysis" in nav[0].options
    nav[0].set_value("📁 PCAP File Analysis").run(timeout=20)
    assert not at.exception
    assert any("OFFLINE PCAP ANALYSIS" in info.value for info in at.info)
    assert any("Clear PCAP Alerts" in b.label for b in at.button)


def test_mixed_protocol_pcap_and_pcapng_accuracy_and_limit_recap(temp_db: Path):
    """Verify TCP, UDP, ICMP, DNS, HTTP, ARP extraction accuracy and limit-change re-analysis."""
    t0 = time.time()
    mixed_packets = [
        # TCP SYN/SYN-ACK handshake (2 TCP packets)
        scapy.Ether() / scapy.IP(src="10.20.0.10", dst="10.20.0.20") / scapy.TCP(sport=40001, dport=443, flags="S"),
        scapy.Ether() / scapy.IP(src="10.20.0.20", dst="10.20.0.10") / scapy.TCP(sport=443, dport=40001, flags="SA"),
        # Plain UDP non-DNS packet
        scapy.Ether() / scapy.IP(src="10.20.0.10", dst="10.20.0.30") / scapy.UDP(sport=50000, dport=9999) / scapy.Raw(b"ping"),
        # ICMP echo request & reply
        scapy.Ether() / scapy.IP(src="10.20.0.10", dst="10.20.0.40") / scapy.ICMP(type=8, code=0),
        scapy.Ether() / scapy.IP(src="10.20.0.40", dst="10.20.0.10") / scapy.ICMP(type=0, code=0),
        # DNS query
        scapy.Ether() / scapy.IP(src="10.20.0.10", dst="10.20.0.53") / scapy.UDP(sport=51000, dport=53) / scapy.DNS(
            rd=1, qd=scapy.DNSQR(qname="api.example.org", qtype="A")
        ),
        # HTTP GET over TCP
        scapy.Ether() / scapy.IP(src="10.20.0.10", dst="10.20.0.80") / scapy.TCP(sport=41000, dport=80, flags="PA") / scapy.Raw(
            b"GET /status HTTP/1.1\r\nHost: web.example.org\r\n\r\n"
        ),
        # Single ARP reply (baseline, no conflict)
        scapy.Ether(src="02:00:00:00:00:01", dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(
            op=2, hwsrc="02:00:00:00:00:01", psrc="10.20.0.1", hwdst="ff:ff:ff:ff:ff:ff", pdst="10.20.0.10"
        ),
    ]
    for idx, pkt in enumerate(mixed_packets):
        pkt.time = t0 + idx * 0.01

    pcap_bytes = _packets_to_pcap_bytes(mixed_packets, use_pcapng=False)
    pcapng_bytes = _packets_to_pcap_bytes(mixed_packets, use_pcapng=True)

    pa = PCAPFileAnalyzer(db_path=temp_db)
    for fname, raw in [("mixed.pcap", pcap_bytes), ("mixed.pcapng", pcapng_bytes)]:
        # First pass capped at 4 packets
        capped = pa.analyze_bytes(fname, raw, max_packets=4)
        assert capped.total_packets == 4
        assert capped.truncated_at_limit is True
        assert capped.max_packet_limit == 4

        # Raising limit on identical bytes re-analyzes rather than returning stale 4-packet cache
        full = pa.analyze_bytes(fname, raw, max_packets=50)
        assert full.duplicate_skipped is False
        assert full.truncated_at_limit is False
        assert full.total_packets == 8
        assert len(full.file_hash) == 64
        assert full.duration_ms >= 0.0
        assert full.alerts_generated == 0
        assert full.protocol_counts == {
            "TCP": 2,
            "ICMP": 2,
            "UDP": 1,
            "DNS": 1,
            "HTTP": 1,
            "ARP": 1,
        }
        for expected_ip in ("10.20.0.1", "10.20.0.10"):
            assert expected_ip in full.observed_source_ips
        for expected_dst in ("10.20.0.20", "10.20.0.30", "10.20.0.40", "10.20.0.53", "10.20.0.80"):
            assert expected_dst in full.observed_destination_ips
