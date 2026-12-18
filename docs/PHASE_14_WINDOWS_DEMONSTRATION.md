# Phase 14 — Windows Live Capture & Demonstration Architecture

## 1. Objective

Phase 14 delivers a complete, standalone Windows demonstration environment for the Network Intrusion Detection System (NIDS) without requiring VMware, VirtualBox, Kali Linux, Ubuntu virtual machines, or WSL.

It preserves the full production NIDS architecture:
> **Capture / Simulation Input → Packet Dissection (`NormalizedPacket`) → Stateful Traffic Analysis → 5 Detection Engines → `AlertManager` → SQLite (`nids_events.db`) → Streamlit Dashboard**

Core principle:
> **"Analyze first, detect second, explain every alert."**

---

## 2. Architecture Components Implemented

### Phase 14A — Windows Live Packet Capture (`backend/capture/`, `backend/pipeline/live_capture.py`)
- **Capture Driver Detection (`get_capture_driver_status`)**:
  - Automatically checks Scapy's Windows capture provider (`use_pcap`) and inspects Windows Npcap paths (`C:\Windows\System32\Npcap`, `wpcap.dll`).
  - Displays clear Npcap setup guidance only when the driver is missing or lacks WinPcap API compatibility.
  - Never silently replaces live capture with fake packets when Npcap is absent.
- **Clean Interface Discovery (`get_selectable_interfaces`)**:
  - Filters out noisy Windows WFP LightWeight Filters, QoS Packet Schedulers, Kernel Debuggers, and WAN Miniports by default (with an optional toggle to reveal all low-level entries).
  - Prioritizes active adapters with valid IPv4 addresses (`Wi-Fi`, `Ethernet`, `Loopback Pseudo-Interface`).
- **Thread-Safe Start/Stop Live Session (`LiveCaptureSession`)**:
  - Runs non-blocking capture slices in a dedicated daemon thread so **Stop Capture** responds promptly even on quiet networks.
  - Forwards every actual captured frame through `NIDSPipeline.process_packet(..., traffic_source="LIVE")`.
  - Handles missing drivers (`DRIVER_MISSING`), unavailable interfaces (`ERROR`), and insufficient permissions (`CaptureError`) gracefully without crashing Streamlit.

### Phase 14B — Controlled Attack Simulation Lab (`backend/pipeline/simulator.py`)
- Constructs controlled in-memory Scapy frames for all five supported attack classes plus benign normal traffic:
  1. **TCP Port Scan** (`PortScanDetector`)
  2. **TCP SYN Anomaly** (`SynAnomalyDetector`)
  3. **ARP Mapping Anomaly** (`ARPAnomalyDetector`)
  4. **ICMP Ping Sweep** (`PingSweepDetector`)
  5. **DNS Anomaly** (`DNSAnomalyDetector`)
  6. **Normal Background Traffic** (ICMP Echo + Reply, completed 3-way TCP handshake + HTTP GET + FIN, normal short DNS query)
- Routes every frame through the **same production `NIDSPipeline`** and persists genuine `DetectionResult` objects via `AlertManager` with `traffic_source="SIMULATED"`.
- **Safe Demo Cleanup (`clear_demo_data` / `clear_simulated_alerts`)**: Deletes only `SIMULATED` alerts from SQLite, preserving any real `LIVE` capture alerts.

### Phase 14C — Enhanced Streamlit Presentation Dashboard (`frontend/dashboard.py`)
- **Expanded KPI Metrics**: Total Alerts, New Alerts, High/Critical, Resolved, Critical, High, Medium, Low, Acknowledged, Capture Status, Live Packet Count, Live Alerts, and Simulated Alerts.
- **Alert Timeline & Distributions**: Chronological Alert Volume Timeline plus Severity, Detection-Type, Status, and Live-vs-Simulated Traffic breakdowns.
- **Search & Multi-Criteria Filters**: Keyword search across IP, alert type, protocol, origin, and reason alongside Severity, Status, Origin (`LIVE` vs `SIMULATED`), Alert Type, and Source IP filters.
- **Explainable Investigation & Triage**: Displays origin badges (`LIVE` vs `SIMULATED`), full detection rationale, JSON technical telemetry, and persistent `NEW` → `ACKNOWLEDGED` → `RESOLVED` status transitions.

### Phase 14D — One-Click Full Demo Workflow
- Clicking **🚀 Run Full Demo** executes Normal Traffic → TCP Port Scan → TCP SYN Anomaly → ARP Mapping Anomaly → ICMP Ping Sweep → DNS Anomaly sequentially through the production `NIDSPipeline`.
- Computes genuine `PASS` / `FAIL` verdicts strictly by comparing actual detector outputs and SQLite inserts against scenario expectations.

---

## 3. Real vs. Simulated Traffic Guarantees

| Dimension | Live Capture Mode (`LIVE`) | Attack Simulation Lab (`SIMULATED`) |
|---|---|---|
| **Packet Source** | Real OS network interface via Scapy + Npcap/libpcap | In-memory Scapy packets (no external wire transmission) |
| **Pipeline Execution** | `NIDSPipeline` → `PacketDissector` → `TrafficAnalyzer` → 5 Detectors | Identical `NIDSPipeline` → `PacketDissector` → `TrafficAnalyzer` → 5 Detectors |
| **SQLite Tagging** | `traffic_source = 'LIVE'` | `traffic_source = 'SIMULATED'` |
| **Clear Demo Data Effect** | Preserved untouched | Safely deleted |
| **Internet / Extra VMs Needed** | Local network traffic or loopback | None (100% self-contained & offline) |

---

## 4. Limitations of Windows Packet Capture

1. **Npcap Driver Dependency**: Windows does not include native raw-socket layer-2 capture for unprivileged Python processes; Scapy requires **Npcap** installed with **"Install Npcap in API-compatible Mode"**.
2. **Loopback Interface (`127.0.0.1`) Capture**: Localhost traffic on Windows is only sniffable if **"Support loopback traffic"** was enabled during Npcap setup.
3. **Administrator Permissions**: Certain Windows adapters or promiscuous-mode captures may require running PowerShell/Terminal as Administrator depending on local Npcap access-control settings ("Restrict Npcap driver's access to Administrators only").
4. **Encrypted Payloads**: HTTPS/TLS payloads remain encrypted on the wire; detections focus on protocol headers, rates, flags, ARP bindings, ICMP sweeps, and cleartext DNS queries.
