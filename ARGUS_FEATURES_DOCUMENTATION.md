# ARGUS | Endpoint Security & Forensics — Feature-Wise Documentation Guide

**Project Title:** Sigma-Rule-Driven Framework for Endpoint Threat Detection, Event Correlation, and Forensic Timeline Reconstruction  
**Application Name:** ARGUS (Endpoint Security & Forensics)  
**Lead Investigator / Author:** Aarya  
**Document Purpose:** Non-technical, feature-by-feature functional guide created for M.Tech academic project documentation, thesis chapters, and presentation walkthroughs.

---

## Introduction

**ARGUS** is an interactive cybersecurity monitoring and digital forensics web application modeled after modern enterprise Endpoint Detection and Response (EDR) and Security Operations Center (SOC) platforms. It helps security analysts monitor Windows computers, detect suspicious behavior using standardized detection rules, group related warning signs into complete attack stories, reconstruct step-by-step forensic timelines, verify digital evidence, and generate formal investigation reports.

Currently, the platform operates as an interactive frontend demonstration powered by realistic simulated Windows security data, with a ready-to-connect database blueprint for future live deployment.

---

## Feature 1: Analyst Login & Access Control

**Where to find it:** Shown automatically when opening the application (`/login`)

### What it does
Protects the security console so only authorized investigators can view sensitive endpoint telemetry, incident records, and forensic evidence.

### Key Capabilities
- **Investigator Sign-In Form:** Accepts an Analyst Call-sign (username) and Security Clearance Passkey (password), including a toggle to show or hide the typed password.
- **Session Retention Option:** Lets the analyst stay signed in across browser refreshes (*"Retain forensic session"*).
- **One-Click Presentation Demo Login:** Includes a quick-fill button (`Aarya • Lead Forensic Investigator`) that automatically fills in the demonstration credentials (`aarya` / `password123`) and signs in immediately—useful during live project demonstrations.
- **Protected Screens:** All operational pages automatically redirect unauthenticated users back to the login screen.
- **Workstation Lock / Sign Out:** Analysts can lock the console and sign out at any time from either the left sidebar profile section or the top-right user menu.

---

## Feature 2: Persistent Workspace Navigation & Header Controls

**Where to find it:** Visible across all logged-in screens

### What it does
Provides a consistent, organized control frame so investigators can move quickly between monitoring, investigation, and reporting tasks.

### Key Capabilities
- **Left Navigation Sidebar:**
  - **Core Operations:** Overview, Endpoints, Security Events, and Detection Rules.
  - **Analysis & Forensics:** Incidents, Investigations, Forensic Evidence, and Reports.
  - **Live Counters:** Small badges next to menu items show live counts (such as online computers, collected events, active rules, active critical incidents, and evidence items).
  - **Analyst Profile & Settings:** Displays the logged-in analyst (**Aarya**) along with a quick **Settings** modal showing the telemetry engine standard, detection rule standard, integrity hashing standard, and database configuration status.
  - **Unlinked Simulation Route:** The Attack Simulation Lab is intentionally kept hidden from the sidebar menu so the main interface behaves like a real production security platform.
- **Top Header Bar:**
  - **Page Title & Breadcrumb:** Shows which section the user is currently viewing.
  - **Global Search Bar:** Lets analysts search across endpoints, events, rules, incidents, and hashes from anywhere in the app.
  - **Live Monitoring Status Indicator:** Displays a live status badge showing how many Windows computers are currently online.
  - **Live UTC Clock:** Shows standardized Universal Coordinated Time (UTC), which is standard practice in digital forensics so timelines stay consistent across time zones.
  - **Alert Bell Dropdown:** Lists the latest critical/high incidents with one-click shortcuts directly into their investigation workspace.

---

## Feature 3: Security Operations Center (SOC) Overview Dashboard

**Where to find it:** Home page (`/`)

### What it does
Acts as the primary command center, giving an immediate visual summary of the security health of all monitored Windows computers.

### Key Capabilities
- **Six Summary Metric Cards:**
  1. **Total Endpoints (24):** Total number of monitored Windows machines.
  2. **Online Endpoints (21):** Machines actively sending health heartbeats.
  3. **Active Threats (08):** Alerts requiring analyst review.
  4. **Critical Incidents (03):** Confirmed multi-step security incidents needing immediate action.
  5. **Events Collected Today (18,452):** Volume of Windows activity logs gathered so far.
  6. **Sigma Rules Active (42):** Number of active threat detection rules running.
- **Interactive Threat Activity Chart:** A visual timeline comparing Critical, High, Medium, and Low severity alert trends. Users can switch between **Last 24 Hours**, **Last 7 Days**, and **Last 30 Days**, and hover over data points for exact counts.
- **Endpoint Health Summary Table:** Groups machines into *Online*, *At Risk*, *Under Investigation*, and *Offline*, and lists top priority hosts by risk score. Clicking any row opens that computer's detailed inspection page.
- **MITRE ATT&CK Activity Panel:** Visualizes the most frequently detected attacker methods (such as *PowerShell*, *Process Injection*, *Registry Run Keys*, *LSASS Memory*, and *Ingress Tool Transfer*). Clicking any technique jumps straight to the matching detection rules.
- **Recent Correlated Incidents Table:** Highlights active attack chains with incident ID, affected computer, severity, number of related events, and current investigation status. Clicking a row opens the full investigation workspace.
- **Live Telemetry Feed & Top Triggered Rules:** Displays a live stream of recent computer actions alongside the most frequently triggered detection rules.

---

## Feature 4: Monitored Windows Endpoints Management

**Where to find it:** **Endpoints** in the sidebar (`/endpoints` and `/endpoints/:id`)

### What it does
Manages the inventory of monitored Windows computers and provides deep visibility into individual machines when suspicious activity is suspected.

### Key Capabilities — Fleet Directory (`/endpoints`)
- **Summary Bar:** Displays Total Enrolled, Agents Online, Endpoints At Risk, and Under Investigation counts.
- **Fleet Table:** Lists Hostname & ID, IP Address, Windows Operating System version, Active Logged-in User, Risk Score, Active Incidents, Last Heartbeat, and Agent Status.
- **Search, Filter & Sort:** Analysts can search by hostname, IP, user, or OS; filter by agent status or risk level (High, Medium, Low); sort by risk, name, or incident count; and browse pages using pagination.
- **Fleet Heartbeat Scan Button:** Allows polling the agent fleet for fresh status updates.

### Key Capabilities — Individual Computer Drill-Down (`/endpoints/:id`)
Clicking any computer opens its dedicated inspection profile containing:
- **Health & Resource Gauges:** Threat Risk Score bar, CPU utilization, RAM usage, and Associated Incidents count.
- **System Overview Tab:** Hardware architecture, corporate domain, system uptime, disk storage usage, and security agent version.
- **Running Processes Tab:** Lists active programs running on that machine (such as `WINWORD.EXE`, `powershell.exe`, `cmd.exe`, `procdump64.exe`), showing who launched them, resource usage, and highlighting suspicious programs.
- **Network Connections Tab:** Displays active TCP/UDP network sockets, remote IP addresses/domains, and flags suspicious Command-and-Control (C2) connections.
- **Action Buttons:**
  - **Network Isolate Host:** Simulates quarantining a compromised computer from the corporate network to stop an attack from spreading.
  - **Collect Volatile Artifacts:** Triggers simulated collection of live forensic artifacts from the machine.

---

## Feature 5: Security Telemetry & Event Explorer

**Where to find it:** **Security Events** in the sidebar (`/events`)

### What it does
Functions as a searchable activity logbook recording granular actions occurring across all monitored Windows computers.

### Key Capabilities
- **Categorized Windows Activity Logs:** Captures six major activity types:
  - *Process Creation* (programs starting)
  - *Network Connection* (outbound/inbound network traffic)
  - *File Creation* (new files written to disk)
  - *Registry Modification* (Windows startup or configuration changes)
  - *Authentication* (user logins)
  - *PowerShell Execution* (script commands run on endpoints)
- **Powerful Filtering:** Filter events by free-text search (command line, file path, username, rule ID), Category, Severity level, and specific Endpoint, with a one-click *Reset Filters* button.
- **Detailed Event Inspector Modal:** Clicking any log entry opens a detailed panel showing exact timestamps, Process ID and Parent Process ID, full command-line text, executable path, logged-in user context, and the linked detection rule.
- **Export Telemetry:** Supports downloading the displayed log records as a structured JSON file for external analysis.

---

## Feature 6: Sigma Threat Detection Rules

**Where to find it:** **Detection Rules** in the sidebar (`/rules`)

### What it does
Showcases the standardized rule engine used to spot malicious patterns inside raw Windows telemetry logs.

### Key Capabilities
- **Rule Metrics Overview:** Tracks Total Sigma Rules, Active Rules, Disabled/Testing Rules, and Total Triggers Today.
- **Pre-Loaded Security Rules Library:** Includes realistic detection rules covering real-world attack behaviors such as:
  - Suspicious or hidden PowerShell execution
  - Base64-encoded PowerShell commands
  - Process injection into legitimate Windows services
  - Windows Registry startup persistence
  - LSASS credential dumping attempts
  - Suspicious file downloads and execution from temporary user folders
  - Office applications unexpectedly spawning command shells
  - Suspicious scheduled task creation
  - Unusual outbound network communication
- **Search & Filter:** Filter rules by keyword, MITRE ATT&CK ID/tactic, severity level, or active/disabled status.
- **Enable / Disable Switch:** Analysts can toggle individual detection rules between *Active* and *Disabled* directly from the table.
- **Rule Inspection Modal:** Clicking any rule opens a detail window displaying the threat description, detection logic summary, MITRE ATT&CK mapping, trigger count, and a formatted **Sigma YAML** specification with a one-click *Copy YAML* button.
- **Transparency Notice:** Clearly indicates that rule matches are demonstrated against simulated Windows telemetry.

---

## Feature 7: Correlated Security Incidents

**Where to find it:** **Incidents** in the sidebar (`/incidents`)

### What it does
Turns dozens of isolated, noisy security alerts into clear, actionable security cases by linking related events together.

### Key Capabilities
- **Automated Incident Grouping:** Combines related process launches, file drops, network connections, and registry changes into named incidents (e.g., *Phishing Macro with Encoded PowerShell Staging and Registry Persistence*, *LSASS Memory Minidump Execution on Domain Controller*, *Process Hollow Injection targeting svchost.exe*).
- **Incident Metrics:** Summarizes Total Incidents, Under Investigation, New/Unassigned, and Contained & Resolved counts.
- **Incident Table & Triage:** Displays Incident ID, Threat Summary & Root Hypothesis, Affected Endpoint, Severity, Risk Score, Correlated Events count, Observation Time, and Current Status.
- **Search, Filter & Sort:** Filter by status (*New*, *Investigating*, *Contained*, *Resolved*, *False Positive*), severity, or search text, and sort by risk score, time, or number of linked events.
- **Direct Workspace Launch:** Clicking any incident opens the full **Investigation Workspace** for that case.

---

## Feature 8: Deep Forensic Investigation Workspace

**Where to find it:** **Investigations** in the sidebar (`/investigations/:id`)

### What it does
Serves as the flagship forensic workbench where analysts examine an entire intrusion from initial entry to containment.

### Key Capabilities
- **Case Header & Status Management:** Displays incident ID, severity badge, target endpoint link, assigned analyst, risk score, and a live dropdown to update the case status (*New*, *Investigating*, *Contained*, *Resolved*, *False Positive*) plus a shortcut button to generate a formal report for that case.
- **Seven Specialized Forensic Tabs:**
  1. **Attack Timeline:** Displays a chronological step-by-step reconstruction of the attack (e.g., user login → opening infected Word document → PowerShell execution → payload download → C2 network connection → registry persistence), with clickable milestones for deeper inspection.
  2. **Process Lineage Tree:** Visually maps parent-to-child program chains (for example: `explorer.exe` → `WINWORD.EXE` → `powershell.exe` → `cmd.exe` → `update_agent.exe`) so analysts can instantly see how an attack unfolded.
  3. **Incident Overview:** Summarizes the threat, root cause hypothesis, and automated correlation logic explaining why those events were linked.
  4. **Event Correlation:** Lists every underlying security event tied to the case in sequential order along with the matched detection rule.
  5. **MITRE ATT&CK:** Displays cards for every attacker tactic and technique observed during the incident.
  6. **Analyst Findings:** Provides an interactive investigation notebook where analysts (**Aarya**) can type and save timestamped findings, actions taken, and conclusions to the case record.
  7. **Forensic Evidence:** Lists all captured digital artifacts associated with that specific incident along with their cryptographic SHA-512 verification hashes.

---

## Feature 9: Digital Forensic Evidence Vault

**Where to find it:** **Forensic Evidence** in the sidebar (`/evidence`)

### What it does
Acts as a secure digital locker that catalogs collected forensic artifacts and ensures they have not been altered or tampered with.

### Key Capabilities
- **Vault Summary Cards:** Tracks Total Artifacts, Verified Integrities, Executable Payloads, and Event Log Archives.
- **Artifact Categories:** Organizes seized evidence into *Windows Event Logs (`.evtx`)*, *Process Information / Memory Dumps (`.dmp`)*, *Registry Information (`.reg`)*, *Suspicious Executables (`.exe`)*, *File Metadata*, and *Network Records (`.pcap`)*.
- **Search & Category Filtering:** Quickly locate artifacts by Evidence ID, filename, host computer, disk path, or SHA-512 hash.
- **Integrity Verification & Detail Modal:** Clicking an item reveals its collection timestamp, file size, collection tool, original endpoint folder path, linked incident, analyst notes, and full SHA-512 fingerprint (with one-click copy and *Verify Hash / Recalculate Integrity* buttons).
- **Simulation Disclosure:** Clearly notes that hashes are realistic demonstration values for academic simulation.

---

## Feature 10: Digital Forensics & Threat Reports

**Where to find it:** **Reports** in the sidebar (`/reports`)

### What it does
Produces formal, presentation-ready security dossiers and audit reports that can be printed, saved as PDFs, or exported for documentation.

### Key Capabilities — Five Complete Report Templates
Analysts can switch seamlessly between five specialized report views using quick-select cards or the template dropdown:
1. **Incident Investigation Report:** Pulls full case details for any selected incident, including risk score, root cause hypothesis, analyst notes, host profile, triggered Sigma rules, MITRE ATT&CK techniques, reconstructed attack timeline, and seized evidence hashes.
2. **Fleet Endpoint Health Summary:** Audits either the entire fleet or a single selected Windows host, summarizing health counts, CPU/RAM usage, isolation status, risk scores, and any flagged suspicious programs.
3. **Sigma Detection Performance Report:** Evaluates detection engine performance, rule hit counts, estimated false-positive rate, log sources, and severity-filtered rule statistics.
4. **Digital Forensic Evidence Custody Log:** Generates an ISO/IEC 27037 and NIST SP 800-86 compliant Chain of Custody ledger filterable by artifact type, complete with SHA-512 checksums and admissibility compliance statement.
5. **Executive Threat Briefing:** Provides a high-level summary for leadership or academic evaluators, featuring Fleet Risk Index, Mean Time to Detect (MTTD), Mean Time to Contain (MTTC), attack campaign summaries, and a prioritized system-hardening roadmap.

### Export Options
- **Print / Save as PDF:** Automatically hides navigation menus and toolbars when printing so the output looks like a clean, official forensic document with investigator sign-off (**Aarya, Lead Forensic Investigator**).
- **Export JSON:** Downloads structured data tailored specifically to whichever report template is active.
- **Export CSV:** Exports tabular report data into spreadsheet-friendly CSV format.

---

## Feature 11: Hidden Attack Simulation Lab (For Live Demos)

**Where to find it:** Accessible only by typing `/sim` directly in the browser address bar (intentionally hidden from the sidebar)

### What it does
Allows the presenter to simulate live cyberattacks step-by-step during a project demonstration and watch the entire ARGUS platform react in real time.

### Key Capabilities
- **Five Pre-Configured Attack Scenarios:**
  1. **Suspicious PowerShell Execution (Office Weaponization)** on `WIN-CLIENT-001`
  2. **Process Injection (Hollowing into svchost.exe)** on `WIN-DEV-004`
  3. **Registry Persistence & Scheduled Task Escalation** on `WIN-FINANCE-002`
  4. **Credential Dumping via LSASS Minidump** on `WIN-ADMIN-003`
  5. **Suspicious File Staging & Outbound C2 Beaconing** on `WIN-CLIENT-001`
- **Interactive Playback Controls:**
  - **Start / Pause / Resume Simulation:** Automatically streams attack events over time.
  - **Step (+1 Event):** Advances the attack one event at a time—ideal when explaining each stage to an evaluation panel.
  - **Speed Selector:** Choose *Slow (3.5s)*, *Normal (1.8s)*, or *Fast (0.8s)* pacing.
  - **Reset State:** Cleanly restores the entire dashboard to its original baseline state.
- **System-Wide Synchronization:** As simulated events run, ARGUS automatically matches Sigma rules, updates endpoint risk scores, creates a newly correlated security incident, reconstructs its attack timeline and process tree, captures forensic evidence items, and reflects those updates across every page in the app.

---

## Feature 12: Database Readiness & Configuration

**Where to find it:** Configured in `supabase/schema.sql`, `src/environments/`, and visible in the Settings modal

### What it does
Prepares the application for future backend persistence by defining a structured PostgreSQL database layout on Supabase.

### Key Capabilities
- **Pre-Built Database Tables:** Defines tables for `endpoints`, `sigma_rules`, `security_events`, `incidents`, `forensic_evidence`, `timeline_events`, and `threat_reports`.
- **Access Security Policies:** Includes Row-Level Security (RLS) rules controlling read and write permissions.
- **Starter Dataset:** Includes initial sample records so the database can be populated quickly using the provided setup script.

---

## Recommended 5-Minute Walkthrough for M.Tech Project Presentation

1. **Login Screen (`/login`):** Click the 1-click demo button to sign in as **Aarya**.
2. **Overview Dashboard (`/`):** Show the 6 health KPIs, switch time ranges on the Threat Activity chart, and point out the MITRE ATT&CK breakdown.
3. **Endpoints (`/endpoints`):** Open `WIN-CLIENT-001` to demonstrate running processes, flagged C2 network connections, and host isolation controls.
4. **Detection Rules (`/rules`):** Open a Sigma rule (such as encoded PowerShell or LSASS access) to show human-readable detection logic alongside its Sigma YAML rule definition.
5. **Incidents & Investigation Workspace (`/incidents` → `/investigations/inc-001`):** Walk through the **Attack Timeline** and **Process Lineage Tree** to show how individual logs become a complete forensic story, and add an analyst note.
6. **Evidence & Reports (`/evidence` → `/reports`):** Verify an artifact's SHA-512 hash, then switch across the 5 report templates and demonstrate Print/PDF or JSON/CSV export.
7. **Live Simulation Demo (`/sim`):** Navigate directly to `/sim`, run or step through an attack scenario, and jump straight into the newly generated incident to show live correlation in action.
