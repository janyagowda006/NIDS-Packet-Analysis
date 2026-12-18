# Phase 13 — Controlled Lab Testing Report

## 1. Objective

Phase 13 validates the end-to-end integration and detection capabilities of the Network Intrusion Detection System (NIDS) across all modular detection engines, the stateful traffic analysis layer, SQLite persistence, lifecycle status management, and the Streamlit security dashboard.

The testing evaluates system compliance with the core engineering principle:
> **"Analyze first, detect second, explain every alert."**

---

## 2. Test Environment

This report clearly and honestly distinguishes between the automated synthetic validation executed in this run and the live two-VM laboratory environment.

### Automated / Synthetic Environment (VERIFIED & COMPLETED)
- **Host Workstation**: Windows 11 (64-bit), Python 3.13.1 virtual environment (`.venv`).
- **Execution Mechanism**: Deterministic Scapy packet streams executed via `scripts/run_lab_tests.py` and pytest test suites (`tests/`).
- **Data Path Evaluated**:
  ```
  Raw Packet Ingestion
           │
           ▼
    PacketDissector ───► NormalizedPacket
           │
           ▼
    TrafficAnalyzer ───► Canonical Flow Records & Sliding Window History
           │
           ▼
    Detection Layer ───► PortScan, SynAnomaly, ARPAnomaly, PingSweep, DNSAnomaly
           │
           ▼
     AlertManager   ───► DetectionResult Serialization & Evidence Integrity
           │
           ▼
   SQLite Storage   ───► nids_events.db (Atomic Insertions, Queries, Status Updates)
           │
           ▼
  Streamlit Layer   ───► Frontend Presentation, Summary Metrics, Distribution Dataframes
  ```
- **Packet Streams**: Synthesized layer-2/layer-3/layer-4 frames mirroring real attack behaviors (TCP SYN probes, incomplete handshakes, conflicting ARP announcements, ICMP sweeps, DNS anomalies, and benign background traffic).

### Live Lab Environment (NOT VERIFIED IN THIS RUN)
- **Status**: **NOT VERIFIED IN THIS RUN**
- **Hardware/Virtualization Inspection Findings**:
  - VirtualBox CLI (`VBoxManage`): Not found / Not installed.
  - VMware CLI (`vmrun`): Not found / Not installed.
  - Hyper-V CLI (`Get-VM`): Not found / Not enabled.
  - Windows Subsystem for Linux (`wsl.exe`): Present in System32 but no distributions installed (`wsl -l -v` returned error: WSL not installed).
  - Hypervisor Processes: No active VirtualBox (`vbox*`), VMware (`vmware*`), or QEMU processes running.
  - Live VM Segments: Neither Kali Linux nor Ubuntu VM instances were running or network-accessible during this run.
- **Safety Compliance**: In adherence with critical safety directives, no live network probes, attacks, or scans were transmitted onto the host's physical Wi-Fi adapter or against external networks.

---

## 3. Detection Test Matrix

| Test Scenario | Automated / Synthetic Validation | Live Two-VM Validation | Overall Result |
|---|---|---|---|
| **Port Scan Detection** | **PASS** (Triggered `Possible Port Scan`, severity `HIGH`, 21 SYN packets across ports 20..40, evidence preserved) | **NOT VERIFIED** (No live Kali/Ubuntu VMs) | **PASS (Synthetic)** |
| **SYN Anomaly Detection** | **PASS** (Triggered `Possible SYN Flood / SYN Anomaly`, severity `HIGH`, 10 half-open SYNs, incomplete ratio 1.00) | **NOT VERIFIED** (No live Kali/Ubuntu VMs) | **PASS (Synthetic)** |
| **ARP Anomaly Detection** | **PASS** (Triggered `Possible ARP Spoofing / ARP Mapping Anomaly`, severity `CRITICAL`, IP-to-MAC conflict detected) | **NOT VERIFIED** (No live Kali/Ubuntu VMs) | **PASS (Synthetic)** |
| **Ping Sweep Detection** | **PASS** (Triggered `Possible Ping Sweep`, severity `MEDIUM`, 15 ICMP Echo Requests across 15 destination IPs) | **NOT VERIFIED** (No live Kali/Ubuntu VMs) | **PASS (Synthetic)** |
| **DNS Anomaly Detection** | **PASS** (Triggered `Possible DNS Anomaly`, severity `LOW`, query length 108 chars > 100 char threshold) | **NOT VERIFIED** (No live Kali/Ubuntu VMs) | **PASS (Synthetic)** |
| **Normal Traffic (False Positives)** | **PASS** (7 benign packets: ICMP echo/reply, full TCP 3-way handshake + payload + FIN, short DNS query produced **0 alerts**) | **NOT VERIFIED** (No live Kali/Ubuntu VMs) | **PASS (Synthetic)** |
| **Cooldown Defense** | **PASS** (Immediate re-transmission of ping sweep within 10s cooldown window produced **0 duplicate alerts**) | **NOT VERIFIED** (No live Kali/Ubuntu VMs) | **PASS (Synthetic)** |
| **Echo Reply Exemption** | **PASS** (15 ICMP Echo Replies Type 0 produced **0 false ping sweep alerts**) | **NOT VERIFIED** (No live Kali/Ubuntu VMs) | **PASS (Synthetic)** |
| **SQLite Persistence** | **PASS** (All detection results successfully inserted into `nids_events.db`, schema fields verified) | **NOT VERIFIED** (No live Kali/Ubuntu VMs) | **PASS (Synthetic)** |
| **Status Workflow** | **PASS** (`NEW` → `ACKNOWLEDGED` → `RESOLVED` verified; invalid status strings correctly raise `ValueError`) | **NOT VERIFIED** (No live Kali/Ubuntu VMs) | **PASS (Synthetic)** |
| **Dashboard Presentation** | **PASS** (Summary metrics, severity counts, alert type distribution, and status breakdown rendered with 0 exceptions) | **NOT VERIFIED** (No live Kali/Ubuntu VMs) | **PASS (Synthetic)** |

---

## 4. Evidence and Artifacts

All verification artifacts generated during the automated test execution are archived locally in `results/`:

1. **Automated Test Suite (pytest)**:
   - Command: `python -m pytest`
   - Output: `240 passed in 7.27s` (0 failures, 0 errors across 12 test modules).
2. **Deterministic Lab Test Suite (`scripts/run_lab_tests.py`)**:
   - Master execution record: `results/lab_summary.json`
3. **Detector-Specific Evidence**:
   - **Port Scan**: `results/port_scan/port_scan_alert.json`, `results/port_scan/port_scan_log.txt`
   - **SYN Anomaly**: `results/syn_anomaly/syn_anomaly_alert.json`, `results/syn_anomaly/syn_anomaly_log.txt`
   - **ARP Anomaly**: `results/arp_anomaly/arp_anomaly_alert.json`, `results/arp_anomaly/arp_anomaly_log.txt`
   - **Ping Sweep**: `results/ping_sweep/ping_sweep_alert.json`, `results/ping_sweep/ping_sweep_log.txt`
   - **DNS Anomaly**: `results/dns_anomaly/dns_anomaly_alert.json`, `results/dns_anomaly/dns_anomaly_log.txt`
4. **Behavioral Verifications**:
   - **Normal Traffic**: `results/normal_traffic_log.txt` (Audit confirming 0 false positives).
   - **Cooldown Defense**: `results/cooldown_test_log.txt` (Audit confirming duplicate alert suppression).
5. **Dashboard & Persistence Verifications**:
   - **Persistence & Triage Transitions**: `results/dashboard/status_transition_log.txt` (Audit confirming `NEW` → `ACKNOWLEDGED` → `RESOLVED` and invalid status rejection).
   - **Dashboard Rendering & Metrics**: `results/dashboard/dashboard_summary.json`, `results/dashboard/dashboard_rendered.txt`

---

## 5. Findings

### Verified
- The entire NIDS ingestion, normalization, stateful flow tracking, detection, alerting, persistence, and presentation pipeline is functionally sound and fully integrated.
- All five detection engines trigger on their respective configured anomaly conditions with complete, explainable technical evidence.
- Normal background traffic does not generate false-positive alerts.
- Detector cooldown logic successfully suppresses duplicate alert flooding.
- The SQLite persistence layer and Streamlit dashboard operate reliably without schema errors or presentation crashes.

### Not Verified
- Live packet capture on a physical layer-2 network interface between two independent virtual machines (Kali Linux VM and Ubuntu Linux VM) was **not verified** in this run due to the absence of active hypervisors or running VM instances on the local host.

---

## 6. Limitations

Synthetic Scapy packet ingestion reliably validates parsing logic, stateful metrics, threshold arithmetic, and database persistence. However, synthetic testing does not evaluate:
1. Physical operating system network driver overhead and NIC buffer queuing under sustained high-volume packet floods.
2. Kernel-level packet loss and dropped ring-buffer frames during extreme promiscuous mode live capture.
3. Asymmetric routing and non-deterministic timing jitter introduced by virtual switches in multi-VM hypervisor networks.

---

## 7. Safety

All automated testing was conducted locally using in-memory and synthetic packet evaluation. In strict accordance with laboratory safety standards:
- No network scanning or attack traffic was directed at external hosts, local LAN devices, or public Internet infrastructure.
- Future live validation must remain strictly restricted to an isolated host-only virtual network segment (e.g., `192.168.56.0/24`) with all external routing disabled.
