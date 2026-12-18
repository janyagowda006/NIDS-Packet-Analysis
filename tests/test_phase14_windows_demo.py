"""Phase 14 Windows Live Capture, Attack Simulation Lab & Full Demo Test Suite.

Validates:
- Phase 14A: Windows capture driver detection, clean selectable interfaces, LiveCaptureSession
  Start/Stop lifecycle, missing Npcap handling, unavailable interface & permission errors,
  and live packet ingestion into SQLite with traffic_source='LIVE'.
- Phase 14B: Controlled Attack Simulation Lab (TCP Port Scan, TCP SYN Anomaly, ARP Mapping Anomaly,
  ICMP Ping Sweep, DNS Anomaly, Normal Traffic) routed through production NIDSPipeline
  with traffic_source='SIMULATED' and demo clear safety (LIVE alerts preserved).
- Phase 14C/D: Granular dashboard analytics (timeline, origin split, search filters) and
  one-click Run Full Demo PASS/FAIL verification.
"""

from __future__ import annotations

import platform
import sqlite3
import time
from pathlib import Path
from unittest.mock import patch

import pandas as pd
import pytest
import scapy.all as scapy
from streamlit.testing.v1 import AppTest

from backend.alert import AlertDatabase, AlertManager, AlertStatus, TrafficSource
from backend.capture.interfaces import (
    CaptureDriverStatus,
    NetworkInterface,
    get_capture_driver_status,
    get_selectable_interfaces,
)
from backend.detection.models import DetectionResult
from backend.parser.models import NormalizedPacket
from backend.pipeline import (
    AttackSimulationLab,
    CaptureStatusState,
    DemoRunReport,
    LiveCaptureSession,
    NIDSPipeline,
)
from frontend.dashboard import (
    build_alerts_dataframe,
    filter_alerts_by_search,
    format_alert_row,
    get_detailed_metrics,
    get_timeline_dataframe,
    get_traffic_source_dataframe,
)


@pytest.fixture
def temp_db(tmp_path: Path) -> Path:
    """Isolated temporary SQLite database per test."""
    return tmp_path / "phase14_test.db"


# ==============================================================================
# PHASE 14A — WINDOWS CAPTURE DRIVER & INTERFACE DISCOVERY
# ==============================================================================

def test_capture_driver_status_reports_accurately():
    """Verify get_capture_driver_status returns valid structured status without crashing."""
    status = get_capture_driver_status()
    assert isinstance(status, CaptureDriverStatus)
    assert isinstance(status.available, bool)
    assert status.platform == platform.system()
    assert len(status.summary) > 0
    if not status.available:
        assert len(status.install_instructions) > 0


def test_windows_missing_driver_includes_npcap_instructions():
    """Verify missing driver on Windows reports Npcap setup guidance clearly."""
    with patch("platform.system", return_value="Windows"), \
         patch("backend.capture.interfaces.is_pcap_driver_available", return_value=False), \
         patch("pathlib.Path.is_dir", return_value=False), \
         patch("pathlib.Path.is_file", return_value=False):
        status = get_capture_driver_status()
        assert status.available is False
        assert status.driver_name == "Npcap"
        assert any("npcap" in step.lower() for step in status.install_instructions)


def test_windows_driver_present_returns_ready():
    """Verify active Npcap driver on Windows reports ready with empty instructions."""
    with patch("platform.system", return_value="Windows"), \
         patch("backend.capture.interfaces.is_pcap_driver_available", return_value=True):
        status = get_capture_driver_status()
        assert status.available is True
        assert status.driver_name == "Npcap"
        assert status.install_instructions == []


def test_get_selectable_interfaces_filters_noisy_virtual_adapters():
    """Verify noisy WFP/QoS/WAN miniport entries are filtered out and active adapters come first."""
    mock_ifaces = [
        NetworkInterface(name="Wi-Fi-QoS Packet Scheduler-0000", description="QoS Packet Scheduler", status="down"),
        NetworkInterface(name="Loopback Pseudo-Interface 1", ipv4_address="127.0.0.1", status="up", is_loopback=True),
        NetworkInterface(name="Wi-Fi", description="Intel Wi-Fi", ipv4_address="192.168.1.25", mac_address="aa:bb:cc:dd:ee:ff", status="up"),
        NetworkInterface(name="WAN Miniport (IP)", description="WAN Miniport (IP)", status="unknown"),
    ]
    with patch("backend.capture.interfaces.get_network_interfaces", return_value=mock_ifaces):
        clean = get_selectable_interfaces(include_filters=False)
        assert [i.name for i in clean] == ["Wi-Fi", "Loopback Pseudo-Interface 1"]

        all_items = get_selectable_interfaces(include_filters=True)
        assert len(all_items) == 4


# ==============================================================================
# PHASE 14A — LIVE CAPTURE SESSION LIFECYCLE & ERROR HANDLING
# ==============================================================================

def test_live_capture_missing_driver_does_not_fake_packets(temp_db: Path):
    """Verify missing capture driver fails gracefully without injecting synthetic traffic."""
    session = LiveCaptureSession(db_path=temp_db)
    missing_status = CaptureDriverStatus(
        available=False,
        platform="Windows",
        driver_name="Npcap",
        summary="Npcap missing",
        details="Install Npcap",
        install_instructions=["Download Npcap"],
    )
    with patch("backend.pipeline.live_capture.get_capture_driver_status", return_value=missing_status):
        snap = session.start(interface="Wi-Fi")

    assert snap.status == CaptureStatusState.DRIVER_MISSING
    assert snap.packets_captured == 0
    assert snap.alerts_generated == 0
    assert "Npcap" in (snap.error_message or "")
    assert session.pipeline.alert_manager.get_alert_count() == 0


def test_live_capture_unavailable_interface_handled_gracefully(temp_db: Path):
    """Verify requesting a missing interface sets ERROR status cleanly."""
    session = LiveCaptureSession(db_path=temp_db)
    ready_status = CaptureDriverStatus(available=True, platform="Windows", driver_name="Npcap", summary="Ready")

    with patch("backend.pipeline.live_capture.get_capture_driver_status", return_value=ready_status), \
         patch("backend.pipeline.live_capture.find_interface_by_name", return_value=None):
        snap = session.start(interface="NonExistentAdapter99", validate_interface=True)

    assert snap.status == CaptureStatusState.ERROR
    assert "unavailable" in (snap.error_message or "").lower()


def test_live_capture_permission_error_handled_gracefully(temp_db: Path):
    """Verify PermissionError inside sniff sets ERROR state safely."""
    session = LiveCaptureSession(db_path=temp_db, slice_timeout_seconds=0.2)
    ready_status = CaptureDriverStatus(available=True, platform="Windows", driver_name="Npcap", summary="Ready")
    mock_iface = NetworkInterface(name="Wi-Fi", ipv4_address="192.168.1.25", status="up")

    with patch("backend.pipeline.live_capture.get_capture_driver_status", return_value=ready_status), \
         patch("backend.pipeline.live_capture.find_interface_by_name", return_value=mock_iface), \
         patch("backend.capture.interfaces.is_pcap_driver_available", return_value=True), \
         patch("scapy.all.sniff", side_effect=PermissionError("Access denied")):
        session.start(interface="Wi-Fi")
        time.sleep(0.3)
        snap = session.get_snapshot()

    assert snap.status == CaptureStatusState.ERROR
    assert "Insufficient permissions" in (snap.error_message or "")


def test_live_capture_processes_real_stream_and_persists_live_alerts(temp_db: Path):
    """Verify live capture forwards packets through NIDSPipeline and tags SQLite alerts as LIVE."""
    session = LiveCaptureSession(db_path=temp_db, slice_timeout_seconds=0.2)
    ready_status = CaptureDriverStatus(available=True, platform="Windows", driver_name="Npcap", summary="Ready")
    mock_iface = NetworkInterface(name="Wi-Fi", ipv4_address="192.168.1.25", status="up")

    # 20 SYN packets representing live scan frames delivered via Scapy sniff callback
    live_scan_packets = [
        scapy.Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff")
        / scapy.IP(src="192.168.1.250", dst="192.168.1.25")
        / scapy.TCP(sport=50000 + i, dport=20 + i, flags="S")
        for i in range(20)
    ]

    delivered = {"done": False}

    def fake_sniff(**kwargs):
        prn = kwargs.get("prn")
        if not delivered["done"] and prn:
            delivered["done"] = True
            for pkt in live_scan_packets:
                prn(pkt)
        else:
            time.sleep(0.05)

    with patch("backend.pipeline.live_capture.get_capture_driver_status", return_value=ready_status), \
         patch("backend.pipeline.live_capture.find_interface_by_name", return_value=mock_iface), \
         patch("backend.capture.interfaces.is_pcap_driver_available", return_value=True), \
         patch("scapy.all.sniff", side_effect=fake_sniff):
        start_snap = session.start(interface="Wi-Fi", bpf_filter="tcp")
        assert start_snap.status == CaptureStatusState.CAPTURING

        deadline = time.time() + 2.0
        while time.time() < deadline and session.get_snapshot().packets_processed < 20:
            time.sleep(0.05)

        stop_snap = session.stop()

    assert stop_snap.status == CaptureStatusState.STOPPED
    assert stop_snap.packets_captured == 20
    assert stop_snap.packets_processed == 20
    assert stop_snap.alerts_generated >= 1
    assert stop_snap.protocol_counts.get("TCP") == 20

    live_alerts = session.pipeline.alert_manager.get_alerts(traffic_source=TrafficSource.LIVE)
    assert len(live_alerts) >= 1
    assert all(a.traffic_source == TrafficSource.LIVE for a in live_alerts)


# ==============================================================================
# PHASE 14B & 14D — SIMULATION LAB, COOLDOWN, DEMO WORKFLOW & CLEAR SAFETY
# ==============================================================================

def test_simulation_lab_all_five_detectors_and_normal_traffic(temp_db: Path):
    """Verify all 5 simulated attack types trigger genuine detectors and normal traffic triggers 0."""
    lab = AttackSimulationLab(db_path=temp_db)

    normal = lab.simulate_normal_traffic()
    assert normal.passed is True
    assert normal.expect_alert is False
    assert normal.triggered_rules == []
    assert normal.alert_ids == []

    scenarios = [
        (lab.simulate_port_scan, "port_scan"),
        (lab.simulate_syn_anomaly, "syn_anomaly"),
        (lab.simulate_arp_anomaly, "arp_spoofing"),
        (lab.simulate_ping_sweep, "ping_sweep"),
        (lab.simulate_dns_anomaly, "dns_anomaly"),
    ]
    for fn, expected_rule in scenarios:
        step = fn()
        assert step.passed is True, f"{expected_rule} failed: {step.notes}"
        assert step.status_label == "PASS"
        assert step.traffic_source == TrafficSource.SIMULATED
        assert expected_rule in step.triggered_rules
        assert len(step.alert_ids) >= 1
        assert len(step.detections) >= 1
        assert step.detections[0].detection_reason
        assert isinstance(step.detections[0].evidence, dict)

    # All persisted alerts must be tagged SIMULATED
    sim_alerts = lab.alert_manager.get_alerts(traffic_source=TrafficSource.SIMULATED)
    assert len(sim_alerts) >= 5
    assert lab.alert_manager.get_alert_count(traffic_source=TrafficSource.LIVE) == 0


def test_simulation_lab_cooldown_suppresses_repeat_alerts(temp_db: Path):
    """Verify repeating an attack scenario immediately respects detector cooldown."""
    lab = AttackSimulationLab(db_path=temp_db)

    first = lab.simulate_ping_sweep()
    assert first.passed is True
    assert len(first.alert_ids) == 1

    # Immediate repeat should be suppressed by configured 10s cooldown -> honest 0 alerts & FAIL verdict
    second = lab.simulate_ping_sweep()
    assert second.alert_ids == []
    assert second.triggered_rules == []
    assert second.passed is False
    assert second.status_label == "FAIL"


def test_clear_demo_data_preserves_live_alerts(temp_db: Path):
    """Verify Clear Demo Data deletes ONLY SIMULATED alerts and keeps LIVE capture alerts intact."""
    mgr = AlertManager(db_path=temp_db)
    mgr.save_alert(
        DetectionResult(
            rule_name="port_scan",
            alert_type="Possible Port Scan",
            severity="HIGH",
            src_ip="10.0.0.50",
            detection_reason="Real live scan",
        ),
        traffic_source=TrafficSource.LIVE,
    )

    lab = AttackSimulationLab(db_path=temp_db, alert_manager=mgr)
    report: DemoRunReport = lab.run_full_demo(reset_pipeline=True)

    assert isinstance(report, DemoRunReport)
    assert report.total_steps == 6
    assert report.all_passed is True
    assert report.passed_count == 6
    assert mgr.get_alert_count(traffic_source=TrafficSource.LIVE) == 1
    assert mgr.get_alert_count(traffic_source=TrafficSource.SIMULATED) >= 5

    # Now clear simulated demo data
    cleared_count = lab.clear_demo_data()
    assert cleared_count >= 5
    assert mgr.get_alert_count(traffic_source=TrafficSource.SIMULATED) == 0
    assert mgr.get_alert_count(traffic_source=TrafficSource.LIVE) == 1


def test_demo_workflow_reports_honest_fail_when_detector_disabled(temp_db: Path):
    """Verify Run Full Demo honestly marks FAIL when a detector fails to fire."""
    pipeline = NIDSPipeline(db_path=temp_db)
    pipeline.ping_sweep_detector.enabled = False
    lab = AttackSimulationLab(db_path=temp_db, pipeline=pipeline)

    report = lab.run_full_demo(reset_pipeline=True)
    assert report.all_passed is False
    ping_step = next(s for s in report.steps if s.scenario_key == "ping_sweep")
    assert ping_step.passed is False
    assert ping_step.status_label == "FAIL"


# ==============================================================================
# PHASE 14A/B/C — DATABASE MIGRATION & DASHBOARD ANALYTICS HELPERS
# ==============================================================================

def test_database_migrates_legacy_alerts_table_without_traffic_source(tmp_path: Path):
    """Verify AlertDatabase safely adds traffic_source='LIVE' to older Phase 10 databases."""
    legacy_db = tmp_path / "legacy_phase10.db"
    conn = sqlite3.connect(str(legacy_db))
    conn.execute(
        """
        CREATE TABLE alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            src_ip TEXT,
            dst_ip TEXT,
            protocol TEXT,
            description TEXT,
            detection_reason TEXT,
            evidence TEXT,
            status TEXT NOT NULL DEFAULT 'NEW'
        );
        """
    )
    conn.execute(
        "INSERT INTO alerts (timestamp, alert_type, severity, src_ip, status) "
        "VALUES ('2026-10-02T10:00:00+00:00', 'Legacy Scan', 'HIGH', '192.168.1.10', 'NEW');"
    )
    conn.commit()
    conn.close()

    mgr = AlertManager(db_path=legacy_db)
    alerts = mgr.get_alerts()
    assert len(alerts) == 1
    assert alerts[0].traffic_source == TrafficSource.LIVE
    assert mgr.get_traffic_source_counts() == {TrafficSource.LIVE: 1}


def test_dashboard_phase14_helpers_and_full_demo_apptest(temp_db: Path, monkeypatch):
    """Verify Phase 14 dashboard metrics, timeline, origin dataframes, search, and Demo click."""
    mgr = AlertManager(db_path=temp_db)
    mgr.save_alert(
        DetectionResult(
            rule_name="arp_spoofing",
            alert_type="Possible ARP Spoofing / ARP Mapping Anomaly",
            severity="CRITICAL",
            src_ip="192.168.1.1",
            protocol="ARP",
            detection_reason="Gateway MAC conflict on LAN",
        ),
        traffic_source=TrafficSource.LIVE,
    )
    lab = AttackSimulationLab(db_path=temp_db, alert_manager=mgr)
    dns_step = lab.simulate_dns_anomaly()
    dns_count = len(dns_step.alert_ids)
    assert dns_count >= 1

    detailed = get_detailed_metrics(mgr)
    assert detailed["total"] == 1 + dns_count
    assert detailed["critical"] == 1
    assert detailed["low"] == dns_count
    assert detailed["live"] == 1
    assert detailed["simulated"] == dns_count

    timeline_df = get_timeline_dataframe(mgr)
    assert isinstance(timeline_df, pd.DataFrame)
    assert not timeline_df.empty
    assert list(timeline_df.columns) == ["Time", "Alerts"]

    source_df = get_traffic_source_dataframe(mgr)
    assert dict(zip(source_df["Traffic Source"], source_df["Count"])) == {
        TrafficSource.LIVE: 1,
        TrafficSource.SIMULATED: dns_count,
    }

    alerts = mgr.get_alerts()
    assert len(filter_alerts_by_search(alerts, "gateway mac")) == 1
    assert len(filter_alerts_by_search(alerts, "simulated")) == dns_count
    assert len(filter_alerts_by_search(alerts, "nonexistent_term_xyz")) == 0

    df_with_src = build_alerts_dataframe(alerts, include_source=True)
    assert "Traffic Source" in df_with_src.columns
    df_default = build_alerts_dataframe(alerts)
    assert "Traffic Source" not in df_default.columns

    # Interactive AppTest navigating to Attack Simulation Lab & clicking 'Run Full Demo'
    monkeypatch.setenv("NIDS_DB_PATH", str(temp_db))
    app_path = str(Path(__file__).resolve().parent.parent / "frontend" / "dashboard.py")
    at = AppTest.from_file(app_path, default_timeout=15)
    at.run()
    assert not at.exception

    # Switch workspace view to Simulation Lab
    nav_radios = [r for r in at.radio if r.key == "nids_workspace_view"]
    assert len(nav_radios) == 1
    nav_radios[0].set_value("🧪 Attack Simulation Lab & Full Demo").run(timeout=15)
    assert not at.exception

    demo_buttons = [b for b in at.button if "Run Full Demo" in b.label]
    assert len(demo_buttons) == 1
    demo_buttons[0].click().run(timeout=15)
    assert not at.exception

    # Verify simulated alerts were added while live alert remained untouched
    assert mgr.get_alert_count(traffic_source=TrafficSource.LIVE) == 1
    assert mgr.get_alert_count(traffic_source=TrafficSource.SIMULATED) >= 6
