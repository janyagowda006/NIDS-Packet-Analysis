"""Secondary Streamlit Workspace Views for NIDS Security Dashboard.

Keeps PCAP File Analysis, Windows Live Packet Capture, and Controlled Attack
Simulation Lab views modular and lazily loaded so the primary overview dashboard
renders quickly and cleanly.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

import pandas as pd
import streamlit as st

from backend.alert import AlertManager, TrafficSource


def get_live_session(manager: AlertManager) -> Any:
    """Retrieve or create a session-scoped LiveCaptureSession bound to manager's DB."""
    from backend.pipeline.live_capture import LiveCaptureSession

    db_key = str(manager.db.db_path)
    if (
        "nids_live_session" not in st.session_state
        or st.session_state.get("nids_live_db_path") != db_key
    ):
        st.session_state["nids_live_session"] = LiveCaptureSession(
            db_path=manager.db.db_path,
            alert_manager=manager,
        )
        st.session_state["nids_live_db_path"] = db_key
    return st.session_state["nids_live_session"]


def get_simulation_lab(manager: AlertManager) -> Any:
    """Retrieve or create a session-scoped AttackSimulationLab bound to manager's DB."""
    from backend.pipeline.simulator import AttackSimulationLab

    db_key = str(manager.db.db_path)
    if (
        "nids_sim_lab" not in st.session_state
        or st.session_state.get("nids_sim_db_path") != db_key
    ):
        st.session_state["nids_sim_lab"] = AttackSimulationLab(
            db_path=manager.db.db_path,
            alert_manager=manager,
        )
        st.session_state["nids_sim_db_path"] = db_key
    return st.session_state["nids_sim_lab"]


def get_pcap_analyzer(manager: AlertManager) -> Any:
    """Retrieve or create a session-scoped PCAPFileAnalyzer bound to manager's DB."""
    from backend.pipeline.pcap_analyzer import PCAPFileAnalyzer

    db_key = str(manager.db.db_path)
    if (
        "nids_pcap_analyzer" not in st.session_state
        or st.session_state.get("nids_pcap_db_path") != db_key
    ):
        st.session_state["nids_pcap_analyzer"] = PCAPFileAnalyzer(
            db_path=manager.db.db_path,
            alert_manager=manager,
        )
        st.session_state["nids_pcap_db_path"] = db_key
    return st.session_state["nids_pcap_analyzer"]


def format_interface_label(iface: Any) -> str:
    """Format a NetworkInterface for clean Windows/Linux dropdown presentation."""
    ip_str = iface.ipv4_address or "No IPv4"
    loop_str = " [Loopback]" if iface.is_loopback else ""
    desc_str = f" — {iface.description}" if iface.description and iface.description != iface.name else ""
    return f"{iface.name}{desc_str} ({ip_str}, status: {iface.status}){loop_str}"


def render_pcap_report_card(report: Any, stretch_kwargs: Dict[str, Any]) -> None:
    """Render structured offline PCAP/PCAPNG analysis metrics, protocol counts, IPs, and evidence."""
    if report.duplicate_skipped:
        st.info(
            f"ℹ️ **Duplicate Upload Skipped:** `{report.filename}` (SHA-256 `{report.file_hash[:12]}...`) "
            "was already analyzed in this session. Displaying existing results without duplicating SQLite alerts."
        )
    elif report.alerts_generated > 0:
        st.warning(
            f"📁 **[PCAP — OFFLINE ANALYSIS]** Completed analysis of `{report.filename}` "
            f"({report.total_packets} packets, {report.alerts_generated} alert(s) persisted with origin `PCAP`)."
        )
    else:
        st.success(
            f"📁 **[PCAP — OFFLINE ANALYSIS]** Completed analysis of `{report.filename}` "
            f"({report.total_packets} packets, 0 security anomalies detected)."
        )

    if report.truncated_at_limit:
        st.warning(
            f"⚠️ Packet processing stopped at the configured limit of `{report.max_packet_limit}` packets."
        )

    size_kb = report.file_size_bytes / 1024.0
    st.caption(
        f"**Filename:** `{report.filename}` | **Size:** `{size_kb:.1f} KB` | "
        f"**Origin Tag:** `{TrafficSource.PCAP}` (Offline Capture) | "
        f"**SHA-256:** `{report.file_hash[:16]}...` | **Duration:** `{report.duration_ms:.1f} ms`"
    )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Packets Processed", report.total_packets)
    m2.metric("Suspicious Packets", report.suspicious_packets)
    m3.metric("Alerts Saved (PCAP)", report.alerts_generated)
    m4.metric("Detected Attack Types", len(report.detected_attack_types))

    p_col, sev_col = st.columns(2)
    with p_col:
        st.markdown("**Packet Counts by Protocol**")
        if report.protocol_counts:
            proto_df = pd.DataFrame([
                {"Protocol": proto, "Packets": cnt}
                for proto, cnt in report.protocol_counts.items()
            ])
            st.dataframe(proto_df, **stretch_kwargs, hide_index=True)
        else:
            st.info("No protocol statistics recorded.")

    with sev_col:
        st.markdown("**Severity & Attack Summary**")
        if report.severity_counts:
            sev_df = pd.DataFrame([
                {"Severity": sev, "Alerts": cnt}
                for sev, cnt in report.severity_counts.items()
            ])
            st.dataframe(sev_df, **stretch_kwargs, hide_index=True)
        else:
            st.info("No anomaly alerts triggered for this capture.")

    ip_c1, ip_c2 = st.columns(2)
    with ip_c1:
        st.markdown("**Source IPs (Alerting / Observed)**")
        src_display = report.source_ips if report.source_ips else report.observed_source_ips
        st.code(", ".join(src_display[:25]) if src_display else "None", language="text")
    with ip_c2:
        st.markdown("**Destination IPs (Alerting / Observed)**")
        dst_display = report.destination_ips if report.destination_ips else report.observed_destination_ips
        st.code(", ".join(dst_display[:25]) if dst_display else "None", language="text")

    if report.detected_attack_types:
        st.markdown("**Detected Attack Types:** " + ", ".join(f"`{t}`" for t in report.detected_attack_types))

    if report.detections:
        st.markdown("**Detected Security Alerts & Evidence**")
        for idx, det in enumerate(report.detections, start=1):
            with st.expander(
                f"Alert #{idx} [{det.severity}] {det.alert_type} — {det.src_ip or 'N/A'} -> {det.dst_ip or 'N/A'} (PCAP)",
                expanded=(idx == 1),
            ):
                st.markdown(f"**Traffic Origin:** `{TrafficSource.PCAP}` (Offline Capture)")
                st.markdown(f"**Rule:** `{det.rule_name}` | **Protocol:** `{det.protocol}` | **Severity:** `{det.severity}`")
                st.markdown(f"**Detection Reason:** {det.detection_reason}")
                st.json(det.evidence)


def render_simulation_step_card(step: Any) -> None:
    """Render detailed explainability output for a single SimulationStepResult."""
    badge = "🧪 [SIMULATED]"
    if step.passed:
        st.success(f"{badge} **{step.title} — {step.status_label}** | {step.notes}")
    else:
        st.warning(f"{badge} **{step.title} — {step.status_label}** | {step.notes}")

    meta_c1, meta_c2, meta_c3, meta_c4 = st.columns(4)
    meta_c1.metric("Packets Generated", step.packets_generated)
    meta_c2.metric("Rules Triggered", len(step.triggered_rules))
    meta_c3.metric("Alerts Saved (SQLite)", len(step.alert_ids))
    meta_c4.metric("Pipeline Latency", f"{step.duration_ms:.1f} ms")

    with st.expander(f"📦 Generated Scapy Packets ({step.packets_generated} packets)", expanded=False):
        for summary in step.packet_summaries:
            st.code(summary, language="text")

    if step.detections:
        for idx, det in enumerate(step.detections, start=1):
            with st.expander(
                f"🔬 Triggered Alert #{idx} [{det.severity}] — {det.alert_type} ({badge})",
                expanded=True,
            ):
                st.markdown(f"**Origin Tag:** `{TrafficSource.SIMULATED}`")
                st.markdown(f"**Rule:** `{det.rule_name}` | **Protocol:** `{det.protocol}` | **Source:** `{det.src_ip}`")
                st.markdown(f"**Detection Reason:** {det.detection_reason}")
                st.json(det.evidence)
    else:
        st.info("No anomaly alert was triggered for this packet batch.")


def render_demo_report(report: Any, stretch_kwargs: Dict[str, Any]) -> None:
    """Render the full multi-step PASS/FAIL demonstration report."""
    header_msg = (
        f"Demo Workflow Completed: {report.passed_count}/{report.total_steps} steps PASSED "
        f"| {report.total_packets_generated} packets processed | {report.total_alerts_saved} SIMULATED alerts saved."
    )
    if report.all_passed:
        st.success(f"🚀 **FULL DEMO RESULT: ALL CHECKS PASSED** — {header_msg}")
    else:
        st.warning(f"⚠️ **FULL DEMO RESULT: REVIEW STEP OUTCOMES** — {header_msg}")

    summary_rows = [
        {
            "Step": step.title,
            "Origin": "SIMULATED",
            "Packets": step.packets_generated,
            "Expected Rule": step.expected_rule or "None (0 Alerts)",
            "Triggered Rules": ", ".join(step.triggered_rules) if step.triggered_rules else "None",
            "Alerts Saved": len(step.alert_ids),
            "Result": step.status_label,
        }
        for step in report.steps
    ]
    st.dataframe(pd.DataFrame(summary_rows), **stretch_kwargs, hide_index=True)

    for step in report.steps:
        with st.expander(f"[{step.status_label}] {step.title} — Evidence & Details", expanded=False):
            render_simulation_step_card(step)


def render_pcap_view(
    manager: AlertManager,
    safe_rerun: Callable[[], None],
    stretch_kwargs: Dict[str, Any],
) -> None:
    """Render the PCAP File Upload & Offline Packet Analysis workspace."""
    from backend.capture.sniffer import PCAPReadError
    from backend.pipeline.pcap_analyzer import PCAPValidationError

    pcap_analyzer = get_pcap_analyzer(manager)

    st.subheader("📁 PCAP File Analysis (Offline Packet Inspection)")
    st.info(
        "📁 **OFFLINE PCAP ANALYSIS** — Upload `.pcap` or `.pcapng` capture files to dissect and evaluate every packet "
        "through the production NIDS pipeline (`Port Scan`, `SYN Anomaly`, `ARP Spoofing`, `Ping Sweep`, `DNS Anomaly`). "
        "Alerts are tagged `PCAP` (never labeled as live network capture), and uploaded bytes are never executed."
    )

    lim_c1, lim_c2 = st.columns(2)
    with lim_c1:
        st.caption(
            f"Configured Upload Limit: **{pcap_analyzer.max_file_size_mb:.0f} MB** | "
            f"Default Packet Cap: **{pcap_analyzer.max_packet_count:,} packets** | "
            "Allowed Types: `.pcap`, `.pcapng`"
        )
    with lim_c2:
        packet_limit_input = st.number_input(
            "Maximum Packets to Analyze",
            min_value=1,
            max_value=max(1, int(pcap_analyzer.max_packet_count)),
            value=int(pcap_analyzer.max_packet_count),
            step=500,
            help="Caps packet ingestion per uploaded file for predictable memory and runtime.",
        )

    uploaded_file = st.file_uploader(
        "Upload Network Capture File (.pcap or .pcapng)",
        type=["pcap", "pcapng"],
        accept_multiple_files=False,
        help="Select a Wireshark/tcpdump/Scapy capture file for offline intrusion detection.",
    )

    force_reanalyze = st.checkbox(
        "Allow re-analysis of identical file (otherwise duplicate clicks reuse cached report)",
        value=False,
    )

    act_c1, act_c2 = st.columns([3, 1])
    with act_c1:
        analyze_clicked = st.button(
            "🔍 Analyze PCAP File",
            disabled=(uploaded_file is None),
            **stretch_kwargs,
            type="primary",
        )
    with act_c2:
        if st.button("🧹 Clear PCAP Alerts", **stretch_kwargs):
            cleared_pcap = pcap_analyzer.clear_pcap_alerts()
            st.session_state.pop("nids_last_pcap_report", None)
            st.success(f"Removed {cleared_pcap} PCAP alert(s). LIVE and SIMULATED alerts preserved.")
            safe_rerun()

    if analyze_clicked and uploaded_file is not None:
        progress_bar = st.progress(0, text="Validating capture file...")
        status_text = st.empty()

        def _on_progress(done: int, total_cap: int) -> None:
            pct = min(0.95, done / max(1, min(total_cap, 2000))) if done < total_cap else 1.0
            progress_bar.progress(pct, text=f"Analyzing packets through NIDS pipeline ({done:,} processed)...")
            status_text.caption(f"Processed `{done:,}` packets so far...")

        try:
            file_bytes = uploaded_file.getvalue()
            report = pcap_analyzer.analyze_bytes(
                filename=uploaded_file.name,
                file_bytes=file_bytes,
                max_packets=int(packet_limit_input),
                skip_duplicate=(not force_reanalyze),
                progress_callback=_on_progress,
            )
            progress_bar.progress(1.0, text=f"Analysis complete ({report.total_packets:,} packets).")
            status_text.empty()
            st.session_state["nids_last_pcap_report"] = report
            safe_rerun()
        except (PCAPValidationError, PCAPReadError) as exc:
            progress_bar.empty()
            status_text.empty()
            st.error(f"Could not analyze uploaded capture file: {exc}")
        except Exception as exc:
            progress_bar.empty()
            status_text.empty()
            st.error(f"Unexpected error while analyzing capture file: {exc}")

    last_pcap_report = st.session_state.get("nids_last_pcap_report")
    if last_pcap_report is not None:
        st.divider()
        render_pcap_report_card(last_pcap_report, stretch_kwargs)


def render_capture_view(
    manager: AlertManager,
    live_snap: Dict[str, Any],
    get_live_snapshot: Callable[[AlertManager], Dict[str, Any]],
    safe_rerun: Callable[[], None],
    stretch_kwargs: Dict[str, Any],
) -> None:
    """Render the Windows Live Packet Capture workspace (Phase 14A)."""
    from backend.capture.interfaces import (
        get_capture_driver_status,
        get_selectable_interfaces,
    )

    st.subheader("📡 Windows Live Packet Capture")
    st.markdown(
        "Captures genuine frames directly from a host network interface, dissects and normalizes them, "
        "and routes them through the production NIDS pipeline (`LIVE` traffic tag). "
        "Never replaces live packet capture with synthetic packets."
    )

    driver_status = get_capture_driver_status()
    if driver_status.available:
        st.success(f"✅ **{driver_status.summary}** — {driver_status.details}")
    else:
        st.warning(f"⚠️ **{driver_status.summary}**  \n{driver_status.details}")
        if driver_status.install_instructions:
            with st.expander("🛠️ Windows Npcap Driver Setup Instructions", expanded=True):
                for step_text in driver_status.install_instructions:
                    st.markdown(f"- {step_text}")

    show_virtual = st.checkbox(
        "Include low-level Windows virtual/WFP filter interfaces",
        value=False,
        help="Uncheck to show primary Wi-Fi, Ethernet, and Loopback adapters cleanly.",
    )
    cache_key = f"nids_ifaces_{show_virtual}"
    if driver_status.available and cache_key not in st.session_state:
        st.session_state[cache_key] = get_selectable_interfaces(include_filters=show_virtual)
    elif not driver_status.available and st.button("🔍 Inspect Host Network Interfaces"):
        st.session_state[cache_key] = get_selectable_interfaces(include_filters=show_virtual)
    selectable_ifaces = st.session_state.get(cache_key, [])

    if selectable_ifaces:
        iface_map = {format_interface_label(i): i.name for i in selectable_ifaces}
        selected_iface_label = st.selectbox(
            "Select Network Interface",
            options=list(iface_map.keys()),
            help="Choose the local network adapter to monitor for live packets.",
        )
        selected_iface_name: Optional[str] = iface_map[selected_iface_label]
    else:
        if driver_status.available:
            st.error("No network interfaces discovered on this host.")
        else:
            st.info("Install Npcap (or click 'Inspect Host Network Interfaces') to populate selectable adapters.")
        selected_iface_name = None

    bpf_input = st.text_input(
        "Optional BPF Capture Filter",
        value="",
        placeholder="Leave empty for all traffic, or enter e.g. tcp, icmp, arp, udp port 53",
        help="Standard Berkeley Packet Filter syntax passed to the capture engine.",
    )

    btn_c1, btn_c2, btn_c3 = st.columns(3)
    is_capturing = bool(live_snap["is_running"])

    with btn_c1:
        start_disabled = is_capturing or (selected_iface_name is None)
        if st.button("▶ Start Capture", disabled=start_disabled, **stretch_kwargs, type="primary"):
            get_live_session(manager).start(interface=selected_iface_name, bpf_filter=bpf_input)
            safe_rerun()

    with btn_c2:
        if st.button("⏹ Stop Capture", disabled=not is_capturing, **stretch_kwargs):
            get_live_session(manager).stop()
            safe_rerun()

    with btn_c3:
        if st.button("🔄 Refresh Capture Status", **stretch_kwargs):
            st.session_state[cache_key] = get_selectable_interfaces(include_filters=show_virtual)
            safe_rerun()

    live_snap = get_live_snapshot(manager)
    st.write("")
    cap_m1, cap_m2, cap_m3, cap_m4 = st.columns(4)
    cap_m1.metric("Capture State", live_snap["status"])
    cap_m2.metric("Active Interface", live_snap["interface"] or "None")
    cap_m3.metric("Live Packets Captured", live_snap["packets_captured"])
    cap_m4.metric("Live Alerts Generated", live_snap["alerts_generated"])

    if live_snap["error_message"]:
        st.error(f"Capture Engine Notice: {live_snap['error_message']}")

    if live_snap["protocol_counts"]:
        st.markdown("**Observed Live Protocol Counts**")
        proto_df = pd.DataFrame([
            {"Protocol": proto, "Packets": count}
            for proto, count in sorted(live_snap["protocol_counts"].items(), key=lambda x: -x[1])
        ])
        st.dataframe(proto_df, **stretch_kwargs, hide_index=True)


def render_simulation_view(
    manager: AlertManager,
    safe_rerun: Callable[[], None],
    stretch_kwargs: Dict[str, Any],
) -> None:
    """Render the Controlled Attack Simulation Lab & One-Click Demo workspace (Phase 14B & 14D)."""
    st.subheader("🧪 Controlled Attack Simulation Lab & One-Click Demo")
    st.info(
        "🧪 **SIMULATED TRAFFIC LAB (100% Safe & Offline)** — Constructs controlled Scapy packets in memory "
        "and runs every packet through the **exact same production NIDS pipeline** (Parser & Normalization → "
        "Traffic Analysis → 5 Detection Engines → Alert Manager → SQLite). Triggered alerts are permanently labeled "
        "`SIMULATED` so they never mix silently with real live-captured traffic."
    )

    st.markdown("### 🚀 One-Click Demonstration Workflow")
    st.caption(
        "Executes Normal Traffic → Port Scan → SYN Anomaly → ARP Mapping Anomaly → Ping Sweep → DNS Anomaly "
        "through the production pipeline and verifies PASS/FAIL from genuine detector outputs."
    )
    demo_c1, demo_c2, demo_c3 = st.columns([2, 2, 1])
    with demo_c1:
        if st.button("🚀 Run Full Demo", **stretch_kwargs, type="primary"):
            report = get_simulation_lab(manager).run_full_demo(reset_pipeline=True)
            st.session_state["nids_last_demo_report"] = report
            st.session_state.pop("nids_last_sim_step", None)
            safe_rerun()
    with demo_c2:
        if st.button("⚡ Run All Detection Tests", **stretch_kwargs):
            report = get_simulation_lab(manager).run_all_detection_tests(reset_pipeline=True)
            st.session_state["nids_last_demo_report"] = report
            st.session_state.pop("nids_last_sim_step", None)
            safe_rerun()
    with demo_c3:
        if st.button("🧹 Reset / Clear Demo Data", **stretch_kwargs):
            removed = get_simulation_lab(manager).clear_demo_data()
            st.session_state.pop("nids_last_demo_report", None)
            st.session_state.pop("nids_last_sim_step", None)
            st.success(f"Cleared {removed} SIMULATED alert(s). LIVE alerts untouched.")
            safe_rerun()

    st.divider()
    st.markdown("### 🎛️ Individual Controlled Attack Scenarios")

    b1, b2, b3 = st.columns(3)
    with b1:
        if st.button("🔍 Simulate TCP Port Scan", **stretch_kwargs):
            st.session_state["nids_last_sim_step"] = get_simulation_lab(manager).simulate_port_scan()
            st.session_state.pop("nids_last_demo_report", None)
            safe_rerun()
        if st.button("📡 Simulate ICMP Ping Sweep", **stretch_kwargs):
            st.session_state["nids_last_sim_step"] = get_simulation_lab(manager).simulate_ping_sweep()
            st.session_state.pop("nids_last_demo_report", None)
            safe_rerun()
    with b2:
        if st.button("🌊 Simulate TCP SYN Anomaly", **stretch_kwargs):
            st.session_state["nids_last_sim_step"] = get_simulation_lab(manager).simulate_syn_anomaly()
            st.session_state.pop("nids_last_demo_report", None)
            safe_rerun()
        if st.button("🌐 Simulate DNS Anomaly", **stretch_kwargs):
            st.session_state["nids_last_sim_step"] = get_simulation_lab(manager).simulate_dns_anomaly()
            st.session_state.pop("nids_last_demo_report", None)
            safe_rerun()
    with b3:
        if st.button("🎭 Simulate ARP Mapping Anomaly", **stretch_kwargs):
            st.session_state["nids_last_sim_step"] = get_simulation_lab(manager).simulate_arp_anomaly()
            st.session_state.pop("nids_last_demo_report", None)
            safe_rerun()
        if st.button("✅ Generate Normal Traffic", **stretch_kwargs):
            st.session_state["nids_last_sim_step"] = get_simulation_lab(manager).simulate_normal_traffic()
            st.session_state.pop("nids_last_demo_report", None)
            safe_rerun()

    st.write("")
    last_demo = st.session_state.get("nids_last_demo_report")
    last_step = st.session_state.get("nids_last_sim_step")

    if last_demo is not None:
        render_demo_report(last_demo, stretch_kwargs)
    elif last_step is not None:
        render_simulation_step_card(last_step)
    else:
        st.caption("Click any simulation button or **🚀 Run Full Demo** above to execute live pipeline verification.")
