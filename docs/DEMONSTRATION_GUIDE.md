# NIDS Demonstration Guide (Windows Examiner Walkthrough)

This guide explains how to launch, operate, and demonstrate the complete Network Intrusion Detection System (NIDS) on a Windows laptop without VMs, Kali Linux, or WSL.

---

## 1. Installing Dependencies

1. Open a terminal (PowerShell) in the project root (`NIDS-Packet-Analysis`).
2. Activate or use the Python virtual environment and install dependencies:
   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
3. *(Optional — Required ONLY for real live Windows NIC capture)* Install **Npcap**:
   - Download Npcap from `https://npcap.com/`.
   - Run the installer as **Administrator**.
   - Ensure **"Install Npcap in API-compatible Mode"** is checked.
   - *(Optional)* Enable **"Support loopback traffic"** if you plan to capture loopback (`127.0.0.1`) traffic.
   - Restart your PowerShell terminal after installation.

> **Note**: Offline PCAP replay and the **Attack Simulation Lab** work completely without Npcap or Administrator privileges.

---

## 2. Starting the Application

Run the Streamlit dashboard from the **project root** (`NIDS-Packet-Analysis`):

```powershell
.\.venv\Scripts\python.exe -m streamlit run frontend/dashboard.py
```

The application opens automatically in your browser (typically `http://localhost:8501`).

---

## 3. Demonstrating Live Windows Packet Capture

1. Navigate to the **📡 Live Windows Capture** tab.
2. Check the **Driver Status Banner**:
   - If Npcap is installed properly, a green confirmation banner appears and selectable adapters (e.g., `Wi-Fi`, `Ethernet`, `Loopback`) populate automatically.
   - If Npcap is not installed, a warning banner explains why live sniffing is unavailable and displays Npcap setup instructions without generating fake packets.
3. Choose an interface from **Select Network Interface** (leave **Include low-level Windows virtual/WFP filter interfaces** unchecked for clean adapter names).
4. Optionally set a BPF filter (for example: `tcp`, `icmp`, `arp`, or `udp port 53`).
5. Click **▶ Start Capture**:
   - Watch **Capture State** change to `CAPTURING`.
   - Click **🔄 Refresh Capture Status** to view live packet counts, processed protocol counts, and any alerts triggered by real network traffic (`LIVE` tag).
6. Click **⏹ Stop Capture** when finished.

---

## 4. Demonstrating the Controlled Attack Simulation Lab

Navigate to the **🧪 Attack Simulation Lab & Full Demo** tab.

### Option A — One-Click Examiner Demo (`🚀 Run Full Demo`)
Click **🚀 Run Full Demo** to execute the complete 6-step verification automatically:
1. Generates benign **Normal Traffic** (verifies **0 false positives**).
2. Simulates a **TCP Port Scan** (triggers `PortScanDetector`, `HIGH`).
3. Simulates a **TCP SYN Anomaly** (triggers `SynAnomalyDetector`, `HIGH`).
4. Simulates an **ARP Mapping Anomaly** (triggers `ARPAnomalyDetector`, `CRITICAL`).
5. Simulates an **ICMP Ping Sweep** (triggers `PingSweepDetector`, `MEDIUM`).
6. Simulates a **DNS Anomaly** (triggers `DNSAnomalyDetector`, `LOW`).

Review the **Demo Verification Summary Table** showing Packets Generated, Expected vs. Actual Triggered Rules, Alerts Saved to SQLite, and genuine `PASS`/`FAIL` verdicts, then expand any row to show the constructed Scapy packet summaries and JSON telemetry.

### Option B — Demonstrating Each Detector Individually
Click individual scenario buttons one by one:
- **✅ Generate Normal Traffic**: Show 0 unexpected alerts.
- **🔍 Simulate TCP Port Scan**: Show vertical port scan detection across 21 ports.
- **🌊 Simulate TCP SYN Anomaly**: Show 55 half-open SYN packets triggering SYN rate and incomplete ratio alerts.
- **🎭 Simulate ARP Mapping Anomaly**: Show conflicting IP-to-MAC gateway binding alert (`CRITICAL`).
- **📡 Simulate ICMP Ping Sweep**: Show 15 ICMP Echo Requests across unique targets (`MEDIUM`).
- **🌐 Simulate DNS Anomaly**: Show oversized domain length anomaly (`LOW`).

> **Tip (Cooldown Demonstration)**: Clicking the **same** individual scenario twice within 10 seconds demonstrates detector cooldown defense suppressing duplicate alert flooding.

---

## 5. Demonstrating Alert Triage, SQLite Persistence & Cleanup

1. Switch to the **📊 Security Overview & Alert Triage** view.
2. Point out the KPI cards separating **Total Alerts**, **Live Alerts**, **PCAP Alerts**, **Simulated Alerts**, **Capture Status**, and **Live Packet Count**.
3. Show the **Alert Volume Timeline**, **Severity Distribution**, and **Detection-Type Distribution** charts.
4. Use the sidebar **Traffic Origin** (`LIVE`, `PCAP`, `SIMULATED`), **Search Alerts**, **Severity**, and **Status** filters.
5. Switch to **📁 PCAP File Analysis** to upload `.pcap` / `.pcapng` files, monitor packet progress, view protocol breakdown & IPs, and clear offline `PCAP` alerts independently without affecting `LIVE` or `SIMULATED` alerts.
6. Select an alert under **Alert Details & Explainability Investigation**:
   - Walk through **Description**, **Detection Reason**, and **Detection Evidence (JSON)** to prove compliance with *"Analyze first, detect second, explain every alert."*
   - Change status from `NEW` → `ACKNOWLEDGED` → `RESOLVED` and click **Apply Status**; refresh the page (`🔄 Refresh Dashboard`) to show SQLite persistence.
7. Click **🧹 Reset / Clear Demo Data** (or sidebar **Clear Simulated Demo Alerts**) to prove that demo alerts are removed cleanly while preserving any `LIVE` and `PCAP` alerts.
