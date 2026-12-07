# ARGUS | Endpoint Security & Forensics
### Unified Rule-Based Framework for Endpoint Threat Detection, Event Correlation, and Forensic Timeline Reconstruction

> **M.Tech Cybersecurity Project**  
> **Student / Investigator:** Aarya  
> **Architecture:** Modern Angular 18 Standalone + Tailwind CSS + Apache ECharts + Reactive Centralized State  

---

## 1. Project Overview

**ARGUS** is an enterprise-grade Security Operations Center (SOC) and Digital Forensics web platform. Built specifically to address Windows endpoint threat detection, the platform integrates **Sysmon operational telemetry**, **Sigma HQ detection rules**, **MITRE ATT&CK technique mappings**, **multi-stage event correlation**, **interactive process execution trees**, and **forensic evidence custody logs**.

The platform is engineered to function like a production EDR/SIEM system with realistic simulated Windows telemetry, rich interactive visualizations, and a dedicated, unlinked **Endpoint Attack Simulation Lab** (`/sim`).

---

## 2. Key Capabilities & Implemented Modules

### A. SOC Monitoring Overview (`/`)
* **Live Fleet Metrics**: Total Endpoints (24), Agents Online (21), Active Threats (8), Critical Incidents (3), Events Collected Today (18,452), Sigma Rules Active (42).
* **Interactive Threat Activity Chart (Apache ECharts)**: 24h/7d/30d time-series breakdown of Critical, High, Medium, and Low severity alerts.
* **Endpoint Health Grid**: Host status breakdown (Online, Offline, At Risk, Under Investigation) with direct host inspection links.
* **Correlated Security Incidents**: Instant access to ongoing multi-stage intrusions.
* **MITRE ATT&CK Technique Distribution**: Detections mapped to T1059.001 (PowerShell), T1055 (Process Injection), T1547.001 (Run Keys), T1003.001 (LSASS Memory), T1105 (Ingress Tool Transfer).
* **Live Telemetry & Trigger Feeds**: Streaming raw Sysmon event logs and top-matching Sigma rules.

### B. Endpoint Fleet Explorer (`/endpoints` & `/endpoints/:id`)
* **Fleet Management Table**: Hostname, Endpoint ID, IP address, Windows OS build, logged-in user, agent heartbeat status, and risk score.
* **Search, Filtering & Pagination**: Filter by agent status (Online, At Risk, Under Investigation, Offline), risk thresholds (High, Medium, Low), and sort by multiple fields.
* **Host Detail Drill-down**:
  1. *Hardware & OS Specs*: Domain membership, architecture, uptime, and Sysmon version.
  2. *Resource Utilization*: Real-time gauges for CPU, RAM, and Disk storage.
  3. *Active Process Explorer*: Sysmon Event 1 process hooks with command-line arguments and threat flags.
  4. *Network Sockets*: Sysmon Event 3 TCP/UDP connections with remote IP, port, socket state, and C2 threat flags.
  5. *Host Containment*: Network isolation action and volatile memory acquisition triggers.

### C. Security Events Telemetry Explorer (`/events`)
* **Sysmon Telemetry Browser**: Process Creation (ID 1), Network Connection (ID 3), File Creation (ID 11), Registry Modification (ID 13), Authentication (ID 4624), and PowerShell Execution.
* **Interactive Inspector Slide-Over**: Detailed PID/PPID hierarchy, complete command-line strings, binary image paths, user context, and matched Sigma rules.
* **JSON Export**: Export filtered telemetry for offline SIEM analysis.

### D. Sigma Threat Detection Engine (`/rules`)
* **Sigma HQ v2.0 Standard Rules**: 10+ realistic, production-grade rules covering:
  * `SIG-WIN-001`: Suspicious PowerShell Execution with Hidden Window (T1059.001)
  * `SIG-WIN-002`: Base64 Encoded PowerShell Command Execution (T1059.001 / T1027)
  * `SIG-WIN-003`: Suspicious Process Injection into Svchost/Notepad (T1055)
  * `SIG-WIN-004`: Registry Persistence via CurrentVersion Run Keys (T1547.001)
  * `SIG-WIN-005`: LSASS Process Memory Access / Credential Dumping (T1003.001)
  * `SIG-WIN-006`: Suspicious Tool Download via Living-Off-The-Land Binaries (T1105)
  * `SIG-WIN-007`: Unusual Parent-Child Relationship - Office Spawning PowerShell (T1204.002)
  * `SIG-WIN-008`: Suspicious Scheduled Task Creation via Schtasks (T1053.005)
  * `SIG-WIN-009`: Unusual Outbound Network Connection from Command Shell (T1071.001)
  * `SIG-WIN-010`: Executable Execution from Volatile User Temp/AppData (T1059.003)
* **Syntax-Highlighted YAML Viewer**: Inspect exact detection conditions, field selections, log sources, and copy rule YAML.
* **Live Rule Toggle**: Enable or disable rules in the active correlation pipeline.

### E. Correlated Incidents & Forensic Workspace (`/incidents` & `/investigations/:id`)
* **Automated Multi-Stage Correlation**: Clustering isolated Sysmon telemetry based on process lineage, shared logon sessions, and temporal proximity.
* **Flagship Investigation Workspace Tabs**:
  1. *Attack Timeline*: Chronological milestones from initial weaponized document opening to C2 socket creation and persistence.
  2. *Process Lineage Tree*: Interactive parent-child tree showing:
     `explorer.exe` &rarr; `WINWORD.EXE` &rarr; `powershell.exe` &rarr; `cmd.exe` &rarr; `update_agent.exe`.
  3. *Incident Overview*: Executive summary, risk score, root cause hypothesis, and analyst case notes.
  4. *Event Correlation Logic*: Explanation of grouping factors (&Delta;t proximity, process hops, logon sessions).
  5. *MITRE ATT&CK Matrix*: Direct adversary mapping cards.
  6. *Analyst Findings*: Interactive notebook to append findings and case progression.
  7. *Seized Evidence*: Attached artifacts with cryptographic digests.

### F. Digital Forensic Evidence & Hashes (`/evidence`)
* **Artifact Inventory**: Seized EVTX logs, memory dumps (`.dmp`), registry exports (`.reg`), and captured binaries (`.exe`).
* **Cryptographic SHA-512 Digest**: Verification status with one-click integrity re-calculation.
* *Demonstration Notice*: Transparent disclosure that hashes represent simulated demonstration values.

### G. Formal Threat & Forensic Reports (`/reports`)
* **Printable Case Dossier**: Formally structured report with print-optimized CSS (`window.print()`).
* **JSON Export**: Raw structured report export for archival.

### H. Hidden Endpoint Attack Simulation Lab (`/sim`)
* **Dedicated Route**: Accessible **only** via direct URL navigation to `http://localhost:4200/sim`.
* **Zero Sidebar / Navigation Links**: Kept completely unlinked from standard menus.
* **5 Attack Scenarios**:
  1. *Suspicious PowerShell Execution (Office Weaponization)*
  2. *Process Injection (Hollowing into svchost.exe)*
  3. *Registry Persistence & Scheduled Task Escalation*
  4. *Credential Dumping via LSASS Minidump*
  5. *Suspicious File Staging & Outbound C2 Beaconing*
* **Playback Controls**: Start, Pause, Resume, Step Through (+1 Event), Reset State, Speed Selector (Slow, Normal, Fast).
* **Live Reactive State Synchronization**: Emitted events, rule matches, and correlated incidents immediately propagate across the entire application (overview cards, telemetry feed, incident count, and host risk scores).

---

## 3. Technology Stack & Architectural Standards

* **Framework**: Angular 18 (Standalone Components, Signals, Lazy Loading)
* **Styling & Design System**: Tailwind CSS with custom SOC midnight theme (`#090d16`, `#0e1626`, `#1b263b`)
* **Data Visualization**: Apache ECharts
* **Icons**: Typed SVG SOC Icon System (`shield`, `terminal`, `cpu`, `network`, `file-code`, etc.)
* **Design Guardrails**: Impeccable Design Quality Principles applied (high contrast, restrained semantic colors, no AI slop gradients, clear visual hierarchy).

---

## 4. Application Route Directory

| Route | Page Title | Navigation Visibility |
|---|---|---|
| `/` | Security Operations Center Overview | Sidebar Navigation Item 1 |
| `/endpoints` | Monitored Windows Endpoints | Sidebar Navigation Item 2 |
| `/endpoints/:id` | Endpoint Hardware & Process Details | Drill-down from Endpoints / Overview |
| `/events` | Security Telemetry & Event Explorer | Sidebar Navigation Item 3 |
| `/rules` | Sigma Threat Detection Rules | Sidebar Navigation Item 4 |
| `/incidents` | Correlated Security Incidents | Sidebar Navigation Item 5 |
| `/investigations/:id` | Digital Forensics Investigation Workspace | Sidebar Navigation Item 6 / Direct Link |
| `/evidence` | Forensic Evidence & Artifact Integrity | Sidebar Navigation Item 7 |
| `/reports` | Forensic Incident & Threat Reports | Sidebar Navigation Item 8 |
| `/sim` | **Endpoint Attack Simulation Lab** | **Hidden** (Direct navigation only: `http://localhost:4200/sim`) |

---

## 5. How to Run the Application

### Prerequisites
* Node.js v18+ or v22+
* npm v9+

### Quick Start
```bash
# 1. Clone or navigate to the project directory
cd d:\WP\ARGUS\Endpoint-Threat-Detection-Forensics

# 2. Start the Angular development server
npm start
# Alternatively:
# npx ng serve

# 3. Open your browser
# Main SOC Dashboard:
http://localhost:4200

# Hidden Attack Simulation Lab:
http://localhost:4200/sim
```

### Production Build
```bash
npm run build
```
The optimized bundle will be compiled to `dist/ARGUS-app`.


