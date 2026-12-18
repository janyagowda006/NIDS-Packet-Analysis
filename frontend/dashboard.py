"""Streamlit Presentation & Operations Layer for Network Intrusion Detection System (NIDS).

Displays security alerts, summary statistics, timeline analytics, live Windows packet
capture controls, controlled attack simulation lab, and one-click demonstration workflows.
Delegates all packet processing, capture, and detection strictly to backend services.
Adheres strictly to the core principle: "Analyze first, detect second, explain every alert."
"""

from __future__ import annotations

import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure project root is present in sys.path regardless of execution working directory
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import pandas as pd
import streamlit as st

from backend.alert import Alert, AlertDatabase, AlertManager, AlertStatus, TrafficSource

# Use `width='stretch'` on newer Streamlit (>=1.50) to avoid expensive deprecation logging,
# falling back cleanly to `use_container_width=True` on older Streamlit releases.
try:
    _st_ver_parts = tuple(int(p) for p in str(getattr(st, "__version__", "1.30")).split(".")[:2])
except Exception:
    _st_ver_parts = (1, 30)
_STRETCH_KWARGS: Dict[str, Any] = {"width": "stretch"} if _st_ver_parts >= (1, 50) else {"use_container_width": True}


def get_alert_manager(
    db_path: Optional[str | Path] = None,
    config_path: Optional[str | Path] = None,
) -> AlertManager:
    """Initialize and return an AlertManager instance."""
    resolved_db = db_path if db_path is not None else os.environ.get("NIDS_DB_PATH")
    return AlertManager(db_path=resolved_db, config_path=config_path)


def safe_rerun() -> None:
    """Trigger a Streamlit rerun safely across different Streamlit versions."""
    if hasattr(st, "rerun"):
        st.rerun()
    elif hasattr(st, "experimental_rerun"):
        st.experimental_rerun()  # pragma: no cover


def get_summary_metrics(manager: AlertManager) -> Dict[str, int]:
    """Retrieve high-level summary counts from the AlertManager."""
    total = manager.get_alert_count()
    new_alerts = manager.get_alert_count(status=AlertStatus.NEW)
    high_count = manager.get_alert_count(severity="HIGH")
    crit_count = manager.get_alert_count(severity="CRITICAL")
    resolved_count = manager.get_alert_count(status=AlertStatus.RESOLVED)
    ack_count = manager.get_alert_count(status=AlertStatus.ACKNOWLEDGED)

    return {
        "total": total,
        "new": new_alerts,
        "high_critical": high_count + crit_count,
        "resolved": resolved_count,
        "acknowledged": ack_count,
    }


def get_detailed_metrics(manager: AlertManager) -> Dict[str, int]:
    """Retrieve granular severity, triage status, and traffic-origin metrics."""
    sev_counts = manager.get_severity_counts()
    status_counts = manager.get_status_counts()
    source_counts = manager.get_traffic_source_counts()

    return {
        "total": manager.get_alert_count(),
        "critical": sev_counts.get("CRITICAL", 0),
        "high": sev_counts.get("HIGH", 0),
        "medium": sev_counts.get("MEDIUM", 0),
        "low": sev_counts.get("LOW", 0),
        "new": status_counts.get(AlertStatus.NEW, 0),
        "acknowledged": status_counts.get(AlertStatus.ACKNOWLEDGED, 0),
        "resolved": status_counts.get(AlertStatus.RESOLVED, 0),
        "live": source_counts.get(TrafficSource.LIVE, 0),
        "simulated": source_counts.get(TrafficSource.SIMULATED, 0),
        "pcap": source_counts.get(TrafficSource.PCAP, 0),
    }


def _build_severity_dataframe_from_counts(counts: Dict[str, int]) -> pd.DataFrame:
    """Build severity distribution DataFrame from an already-fetched count dict."""
    if not counts:
        return pd.DataFrame(columns=["Severity", "Count"])

    desired_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    ordered_data: List[Dict[str, Any]] = []

    for sev in desired_order:
        if sev in counts:
            ordered_data.append({"Severity": sev, "Count": counts[sev]})

    for k, v in counts.items():
        if k not in desired_order:
            ordered_data.append({"Severity": k, "Count": v})

    return pd.DataFrame(ordered_data)


def get_severity_dataframe(manager: AlertManager) -> pd.DataFrame:
    """Return aggregated severity counts as a structured DataFrame."""
    return _build_severity_dataframe_from_counts(manager.get_severity_counts())


def _build_alert_type_dataframe_from_counts(counts: Dict[str, int]) -> pd.DataFrame:
    """Build alert type distribution DataFrame from an already-fetched count dict."""
    if not counts:
        return pd.DataFrame(columns=["Alert Type", "Count"])

    data = [{"Alert Type": k, "Count": v} for k, v in sorted(counts.items(), key=lambda x: -x[1])]
    return pd.DataFrame(data)


def get_alert_type_dataframe(manager: AlertManager) -> pd.DataFrame:
    """Return aggregated alert type counts as a structured DataFrame."""
    return _build_alert_type_dataframe_from_counts(manager.get_alert_type_counts())


def _build_status_dataframe_from_counts(counts: Dict[str, int]) -> pd.DataFrame:
    """Build status distribution DataFrame from an already-fetched count dict."""
    if not counts:
        return pd.DataFrame(columns=["Status", "Count"])

    desired_order = [AlertStatus.NEW, AlertStatus.ACKNOWLEDGED, AlertStatus.RESOLVED]
    ordered_data: List[Dict[str, Any]] = []

    for st_name in desired_order:
        if st_name in counts:
            ordered_data.append({"Status": st_name, "Count": counts[st_name]})

    for k, v in counts.items():
        if k not in desired_order:
            ordered_data.append({"Status": k, "Count": v})

    return pd.DataFrame(ordered_data)


def get_status_dataframe(manager: AlertManager) -> pd.DataFrame:
    """Return aggregated status counts as a structured DataFrame."""
    return _build_status_dataframe_from_counts(manager.get_status_counts())


def _build_traffic_source_dataframe_from_counts(counts: Dict[str, int]) -> pd.DataFrame:
    """Build traffic origin distribution DataFrame from an already-fetched count dict."""
    if not counts:
        return pd.DataFrame(columns=["Traffic Source", "Count"])

    desired_order = [TrafficSource.LIVE, TrafficSource.PCAP, TrafficSource.SIMULATED]
    ordered_data: List[Dict[str, Any]] = []
    for src in desired_order:
        if src in counts:
            ordered_data.append({"Traffic Source": src, "Count": counts[src]})
    for k, v in counts.items():
        if k not in desired_order:
            ordered_data.append({"Traffic Source": k, "Count": v})

    return pd.DataFrame(ordered_data)


def get_traffic_source_dataframe(manager: AlertManager) -> pd.DataFrame:
    """Return aggregated traffic origin counts (LIVE vs SIMULATED) as a DataFrame."""
    return _build_traffic_source_dataframe_from_counts(manager.get_traffic_source_counts())


def _build_timeline_dataframe_from_alerts(alerts: List[Alert]) -> pd.DataFrame:
    """Build chronological timeline DataFrame from an already-fetched list of alerts."""
    if not alerts:
        return pd.DataFrame(columns=["Time", "Alerts"])

    buckets: Dict[str, int] = {}
    for alert in reversed(alerts):
        label = _format_timeline_bucket(alert.timestamp)
        buckets[label] = buckets.get(label, 0) + 1

    rows = [{"Time": ts, "Alerts": count} for ts, count in sorted(buckets.items())]
    return pd.DataFrame(rows)


def get_timeline_dataframe(manager: AlertManager, limit: int = 200) -> pd.DataFrame:
    """Build a chronological alert-count timeline DataFrame grouped by minute bucket."""
    return _build_timeline_dataframe_from_alerts(manager.get_alerts(limit=limit))


def _format_timeline_bucket(raw_ts: str) -> str:
    """Parse an ISO timestamp string into a minute-resolution sortable label."""
    if not raw_ts:
        return "Unknown"
    try:
        dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M")
    except Exception:
        return str(raw_ts)[:16]


def format_alert_row(alert: Alert, include_source: bool = False) -> Dict[str, Any]:
    """Format an Alert dataclass into a clean tabular representation."""
    row: Dict[str, Any] = {
        "ID": alert.id,
        "Timestamp": alert.timestamp,
        "Alert Type": alert.alert_type,
        "Severity": alert.severity,
        "Source IP": alert.src_ip if alert.src_ip else "N/A",
        "Destination IP": alert.dst_ip if alert.dst_ip else "N/A",
        "Protocol": alert.protocol if alert.protocol else "UNKNOWN",
        "Status": alert.status,
    }
    if include_source:
        origin = getattr(alert, "traffic_source", TrafficSource.LIVE) or TrafficSource.LIVE
        row["Traffic Source"] = TrafficSource.validate(origin) if origin in TrafficSource.VALID_SOURCES else str(origin)
    return row


def build_alerts_dataframe(alerts: List[Alert], include_source: bool = False) -> pd.DataFrame:
    """Convert a list of Alert dataclasses into a pandas DataFrame."""
    base_cols = [
        "ID",
        "Timestamp",
        "Alert Type",
        "Severity",
        "Source IP",
        "Destination IP",
        "Protocol",
        "Status",
    ]
    if include_source:
        base_cols.append("Traffic Source")

    if not alerts:
        return pd.DataFrame(columns=base_cols)
    return pd.DataFrame([format_alert_row(a, include_source=include_source) for a in alerts])


def filter_alerts_by_search(alerts: List[Alert], search_query: str) -> List[Alert]:
    """Filter alert objects case-insensitively across key textual and network attributes."""
    query = (search_query or "").strip().lower()
    if not query:
        return alerts

    matched: List[Alert] = []
    for alert in alerts:
        haystack = " ".join([
            str(alert.id),
            alert.alert_type or "",
            alert.severity or "",
            alert.src_ip or "",
            alert.dst_ip or "",
            alert.protocol or "",
            alert.status or "",
            getattr(alert, "traffic_source", TrafficSource.LIVE) or "",
            alert.description or "",
            alert.detection_reason or "",
        ]).lower()
        if query in haystack:
            matched.append(alert)
    return matched


def _get_live_snapshot(manager: AlertManager) -> Dict[str, Any]:
    """Return current live capture snapshot dict without eagerly importing pipeline on first load."""
    db_key = str(manager.db.db_path)
    if (
        "nids_live_session" in st.session_state
        and st.session_state.get("nids_live_db_path") == db_key
    ):
        snap = st.session_state["nids_live_session"].get_snapshot()
        return {
            "status": snap.status,
            "interface": snap.interface,
            "packets_captured": snap.packets_captured,
            "alerts_generated": snap.alerts_generated,
            "error_message": snap.error_message,
            "protocol_counts": snap.protocol_counts,
            "is_running": snap.is_running,
        }
    return {
        "status": "IDLE",
        "interface": None,
        "packets_captured": 0,
        "alerts_generated": 0,
        "error_message": None,
        "protocol_counts": {},
        "is_running": False,
    }


def _views() -> Any:
    """Lazily import secondary workspace views to keep initial dashboard startup fast."""
    from frontend import views

    return views


def render_dashboard(manager: Optional[AlertManager] = None) -> None:
    """Main rendering routine for the Streamlit NIDS Security Dashboard."""
    st.set_page_config(
        page_title="NIDS Security Dashboard",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    if manager is None:
        manager = get_alert_manager()

    live_snap = _get_live_snapshot(manager)

    # Fetch counts once per render using grouped aggregations (reduces SQLite open/close overhead)
    status_counts = manager.get_status_counts()
    total_alerts = sum(status_counts.values())
    if total_alerts == 0:
        sev_counts: Dict[str, int] = {}
        type_counts: Dict[str, int] = {}
        source_counts: Dict[str, int] = {}
    else:
        sev_counts = manager.get_severity_counts()
        type_counts = manager.get_alert_type_counts()
        source_counts = manager.get_traffic_source_counts()
    metrics = {
        "total": total_alerts,
        "new": status_counts.get(AlertStatus.NEW, 0),
        "high_critical": sev_counts.get("HIGH", 0) + sev_counts.get("CRITICAL", 0),
        "resolved": status_counts.get(AlertStatus.RESOLVED, 0),
        "acknowledged": status_counts.get(AlertStatus.ACKNOWLEDGED, 0),
    }
    detailed = {
        "total": total_alerts,
        "critical": sev_counts.get("CRITICAL", 0),
        "high": sev_counts.get("HIGH", 0),
        "medium": sev_counts.get("MEDIUM", 0),
        "low": sev_counts.get("LOW", 0),
        "new": metrics["new"],
        "acknowledged": metrics["acknowledged"],
        "resolved": metrics["resolved"],
        "live": source_counts.get(TrafficSource.LIVE, 0),
        "simulated": source_counts.get(TrafficSource.SIMULATED, 0),
        "pcap": source_counts.get(TrafficSource.PCAP, 0),
    }

    # --------------------------------------------------------------------------
    # SIDEBAR: Controls, Live Capture Quick Indicator & Filters
    # --------------------------------------------------------------------------
    with st.sidebar:
        st.header("⚙️ Dashboard Controls")
        st.caption(f"Database: `{manager.db.db_path}`")
        st.caption(f"Capture State: `{live_snap['status']}` | Packets: `{live_snap['packets_captured']}`")

        if st.button("🔄 Refresh Dashboard", **_STRETCH_KWARGS):
            safe_rerun()

        st.divider()
        st.subheader("🔍 Search & Alert Filters")

        search_query = st.text_input(
            "Search Alerts",
            value="",
            placeholder="IP, rule, reason, ID...",
            help="Case-insensitive text search across alert type, IPs, protocol, and detection reason.",
        )

        traffic_source_choice = st.selectbox(
            "Traffic Origin",
            options=["All", TrafficSource.LIVE, TrafficSource.PCAP, TrafficSource.SIMULATED],
            index=0,
            help="Separate live interface capture alerts, offline PCAP file alerts, and simulation lab alerts.",
        )

        severity_choice = st.selectbox(
            "Severity",
            options=["All", "CRITICAL", "HIGH", "MEDIUM", "LOW"],
            index=0,
            help="Filter alerts by severity level.",
        )

        status_choice = st.selectbox(
            "Status",
            options=["All", AlertStatus.NEW, AlertStatus.ACKNOWLEDGED, AlertStatus.RESOLVED],
            index=0,
            help="Filter alerts by lifecycle triage status.",
        )

        existing_types = sorted(list(type_counts.keys()))
        type_choice = st.selectbox(
            "Alert Type",
            options=["All"] + existing_types,
            index=0,
            help="Filter alerts by specific threat or anomaly type.",
        )

        source_ip_input = st.text_input(
            "Source IP",
            value="",
            placeholder="e.g. 192.168.100.101",
            help="Filter alerts originating from a specific source IP.",
        )

        limit_choice = st.selectbox(
            "Alert Limit",
            options=[25, 50, 100, 200],
            index=1,
            help="Maximum number of alerts to inspect.",
        )

        st.divider()
        st.subheader("🧹 Housekeeping")
        if st.button("Clear Simulated Demo Alerts", **_STRETCH_KWARGS):
            removed = _views().get_simulation_lab(manager).clear_demo_data()
            st.session_state.pop("nids_last_sim_step", None)
            st.session_state.pop("nids_last_demo_report", None)
            st.sidebar.success(f"Removed {removed} SIMULATED alert(s). LIVE and PCAP alerts preserved.")
            safe_rerun()
        if st.button("Clear Offline PCAP Alerts", **_STRETCH_KWARGS):
            removed_pcap = _views().get_pcap_analyzer(manager).clear_pcap_alerts()
            st.session_state.pop("nids_last_pcap_report", None)
            st.sidebar.success(f"Removed {removed_pcap} PCAP alert(s). LIVE and SIMULATED alerts preserved.")
            safe_rerun()

    # --------------------------------------------------------------------------
    # HEADER & EXECUTIVE METRICS
    # --------------------------------------------------------------------------
    st.title("🛡️ NIDS Security Dashboard")
    st.caption("Network Intrusion Detection System — Windows Live Capture, PCAP File Analysis, Simulation Lab & Alert Triage")
    st.markdown(
        "*Core principle: **“Analyze first, detect second, explain every alert.”***"
    )
    st.write("")

    # Row 1: Primary 4 KPI cards (keeps Total Alerts as first metric)
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Total Alerts", metrics["total"])
    with col2:
        st.metric("New Alerts", metrics["new"])
    with col3:
        st.metric("High / Critical Severity", metrics["high_critical"])
    with col4:
        st.metric("Resolved Alerts", metrics["resolved"])

    # Row 2: Granular Severities & Lifecycle Status
    s_col1, s_col2, s_col3, s_col4, s_col5 = st.columns(5)
    s_col1.metric("Critical Alerts", detailed["critical"])
    s_col2.metric("High Alerts", detailed["high"])
    s_col3.metric("Medium Alerts", detailed["medium"])
    s_col4.metric("Low Alerts", detailed["low"])
    s_col5.metric("Acknowledged Alerts", detailed["acknowledged"])

    # Row 3: Capture Status & Traffic Origin Telemetry
    c_col1, c_col2, c_col3, c_col4, c_col5 = st.columns(5)
    c_col1.metric("Capture Status", live_snap["status"])
    c_col2.metric("Live Packet Count", live_snap["packets_captured"])
    c_col3.metric("Live Alerts", detailed["live"])
    c_col4.metric("PCAP Alerts", detailed["pcap"])
    c_col5.metric("Simulated Alerts", detailed["simulated"])

    st.write("")

    # --------------------------------------------------------------------------
    # WORKSPACE NAVIGATION (Renders active view cleanly without redundant hidden widgets)
    # --------------------------------------------------------------------------
    VIEW_OVERVIEW = "📊 Security Overview & Alert Triage"
    VIEW_PCAP = "📁 PCAP File Analysis"
    VIEW_CAPTURE = "📡 Live Windows Capture"
    VIEW_SIMULATION = "🧪 Attack Simulation Lab & Full Demo"

    active_view = st.radio(
        "Workspace",
        options=[VIEW_OVERVIEW, VIEW_PCAP, VIEW_CAPTURE, VIEW_SIMULATION],
        index=0,
        horizontal=True,
        label_visibility="collapsed",
        key="nids_workspace_view",
    )

    # ==========================================================================
    # VIEW 1: SECURITY OVERVIEW, ANALYTICS, TIMELINE & TRIAGE
    # ==========================================================================
    if active_view == VIEW_OVERVIEW:
        if total_alerts == 0:
            st.info(
                "ℹ️ **No alerts have been recorded yet.**  \n"
                "Upload a `.pcap`/`.pcapng` under **📁 PCAP File Analysis**, launch **🧪 Attack Simulation Lab & Full Demo**, "
                "or start **📡 Live Windows Capture** (requires Npcap) above to populate alerts."
            )
        else:
            st.subheader("📈 Alert Timeline & Threat Analytics")
            has_active_filter = any([
                severity_choice != "All",
                status_choice != "All",
                type_choice != "All",
                traffic_source_choice != "All",
                bool(source_ip_input.strip()),
            ])
            filtered_alerts = manager.get_alerts(
                limit=int(limit_choice),
                severity=severity_choice if severity_choice != "All" else None,
                status=status_choice if status_choice != "All" else None,
                alert_type=type_choice if type_choice != "All" else None,
                src_ip=source_ip_input.strip() if source_ip_input.strip() else None,
                traffic_source=traffic_source_choice if traffic_source_choice != "All" else None,
            )

            df_timeline = (
                _build_timeline_dataframe_from_alerts(filtered_alerts)
                if not has_active_filter and len(filtered_alerts) < int(limit_choice)
                else get_timeline_dataframe(manager)
            )
            chart_col1, chart_col2, chart_col3 = st.columns(3)
            with chart_col1:
                st.markdown("**Alert Volume Timeline**")
                if df_timeline.empty:
                    st.info("No alert timeline data available yet.")
                else:
                    st.area_chart(df_timeline.set_index("Time")["Alerts"], color="#ff6b6b")

            with chart_col2:
                st.markdown("**Severity Distribution**")
                df_sev = _build_severity_dataframe_from_counts(sev_counts)
                if df_sev.empty:
                    st.info("No severity data available.")
                else:
                    st.bar_chart(df_sev.set_index("Severity")["Count"], color="#ff4b4b")

            with chart_col3:
                st.markdown("**Detection-Type Distribution**")
                df_types = _build_alert_type_dataframe_from_counts(type_counts)
                if df_types.empty:
                    st.info("No alert type data available.")
                else:
                    st.bar_chart(df_types.set_index("Alert Type")["Count"], color="#29b5e8")

            st.caption(
                f"Status Breakdown — **NEW:** `{metrics['new']}` | **ACKNOWLEDGED:** `{metrics['acknowledged']}` | "
                f"**RESOLVED:** `{metrics['resolved']}`  •  Origin Split — **LIVE:** `{detailed['live']}` | "
                f"**PCAP:** `{detailed['pcap']}` | **SIMULATED:** `{detailed['simulated']}`"
            )

            st.divider()
            st.subheader("📋 Alert History & Triage Table")

            filtered_alerts = filter_alerts_by_search(filtered_alerts, search_query)
            df_alerts = build_alerts_dataframe(filtered_alerts, include_source=True)

            if df_alerts.empty:
                st.warning("No alerts match the active search or filter criteria.")
            else:
                st.dataframe(df_alerts, **_STRETCH_KWARGS, hide_index=True)

            st.divider()
            st.subheader("🔍 Alert Details & Explainability Investigation")

            if not filtered_alerts:
                st.info("Adjust filters above to inspect explainability evidence and update status.")
            else:
                alert_options = {
                    f"Alert #{a.id} — [{getattr(a, 'traffic_source', TrafficSource.LIVE)}] [{a.severity}] "
                    f"{a.alert_type} ({a.src_ip or 'unknown'} -> {a.dst_ip or 'unknown'})": a.id
                    for a in filtered_alerts
                }

                selected_label = st.selectbox(
                    "Select Alert to Inspect",
                    options=list(alert_options.keys()),
                    help="Choose an alert to inspect detection rationale, origin tag, and JSON telemetry.",
                )
                selected_id = alert_options[selected_label]
                selected_alert = next((a for a in filtered_alerts if a.id == selected_id), None)
                if selected_alert is None:
                    selected_alert = manager.get_alert(selected_id)

                if selected_alert is not None:
                    origin_val = getattr(selected_alert, "traffic_source", TrafficSource.LIVE)
                    if origin_val == TrafficSource.SIMULATED:
                        st.info("🧪 **Traffic Origin: SIMULATED** — Generated via the Controlled Attack Simulation Lab.")
                    elif origin_val == TrafficSource.PCAP:
                        st.info("📁 **Traffic Origin: PCAP (Offline Analysis)** — Extracted from an uploaded `.pcap`/`.pcapng` file (not live capture).")
                    else:
                        st.success("🟢 **Traffic Origin: LIVE** — Generated from live interface packet capture.")

                    d_col1, d_col2, d_col3, d_col4 = st.columns(4)
                    with d_col1:
                        st.markdown(f"**Alert ID:** `{selected_alert.id}`")
                        st.markdown(f"**Status:** `{selected_alert.status}`")
                    with d_col2:
                        st.markdown(f"**Severity:** `{selected_alert.severity}`")
                        st.markdown(f"**Protocol:** `{selected_alert.protocol or 'N/A'}`")
                    with d_col3:
                        st.markdown(f"**Source IP:** `{selected_alert.src_ip or 'N/A'}`")
                        st.markdown(f"**Destination IP:** `{selected_alert.dst_ip or 'N/A'}`")
                    with d_col4:
                        st.markdown(f"**Timestamp:** `{selected_alert.timestamp}`")
                        st.markdown(f"**Traffic Origin:** `{origin_val}`")

                    st.write("")
                    with st.expander("📖 Detection Rationale & Description", expanded=True):
                        st.markdown(f"**Alert Type:** `{selected_alert.alert_type}`")
                        st.markdown(f"**Description:**  \n{selected_alert.description or 'No description provided.'}")
                        st.markdown(f"**Detection Reason:**  \n{selected_alert.detection_reason or 'No technical reason provided.'}")

                    with st.expander("🔬 Detection Evidence & Technical Telemetry", expanded=True):
                        if selected_alert.evidence:
                            st.json(selected_alert.evidence)
                        else:
                            st.info("No structured evidence attached to this alert.")

                    st.write("")
                    st.markdown("##### ✏️ Update Alert Status")
                    up_col1, up_col2 = st.columns([3, 1])
                    status_choices = [AlertStatus.NEW, AlertStatus.ACKNOWLEDGED, AlertStatus.RESOLVED]
                    current_idx = status_choices.index(selected_alert.status) if selected_alert.status in status_choices else 0

                    with up_col1:
                        new_status = st.selectbox(
                            "Assign New Status",
                            options=status_choices,
                            index=current_idx,
                            key=f"status_select_{selected_alert.id}",
                            label_visibility="collapsed",
                        )
                    with up_col2:
                        if st.button("Apply Status", **_STRETCH_KWARGS, key=f"btn_update_{selected_alert.id}"):
                            if new_status != selected_alert.status:
                                manager.update_status(selected_alert.id, new_status)
                                st.success(f"Alert #{selected_alert.id} status updated to '{new_status}'!")
                                safe_rerun()
                            else:
                                st.info(f"Alert #{selected_alert.id} already has status '{new_status}'.")

    # ==========================================================================
    # VIEW 2: PCAP FILE UPLOAD & OFFLINE PACKET ANALYSIS
    # ==========================================================================
    elif active_view == VIEW_PCAP:
        _views().render_pcap_view(manager, safe_rerun, _STRETCH_KWARGS)

    # ==========================================================================
    # VIEW 3: LIVE WINDOWS PACKET CAPTURE (PHASE 14A)
    # ==========================================================================
    elif active_view == VIEW_CAPTURE:
        _views().render_capture_view(
            manager,
            live_snap,
            _get_live_snapshot,
            safe_rerun,
            _STRETCH_KWARGS,
        )

    # ==========================================================================
    # VIEW 4: CONTROLLED ATTACK SIMULATION LAB & FULL DEMO (PHASE 14B & 14D)
    # ==========================================================================
    elif active_view == VIEW_SIMULATION:
        _views().render_simulation_view(manager, safe_rerun, _STRETCH_KWARGS)


if __name__ == "__main__":
    render_dashboard()
