export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
export type IncidentStatus = 'New' | 'Investigating' | 'Contained' | 'Resolved' | 'False Positive';
export type EndpointStatus = 'Online' | 'Offline' | 'At Risk' | 'Under Investigation';
export type EventCategory = 
  | 'Process Creation' 
  | 'Network Connection' 
  | 'File Creation' 
  | 'Registry Modification' 
  | 'Authentication' 
  | 'PowerShell Execution';

export type EvidenceCategory = 
  | 'Windows Event Logs' 
  | 'Process Information' 
  | 'File Metadata' 
  | 'Network Records' 
  | 'Registry Information' 
  | 'Suspicious Executables';

export interface ProcessItem {
  pid: number;
  ppid: number;
  name: string;
  commandLine: string;
  cpu: number;
  memory: string;
  user: string;
  startTime: string;
  isSuspicious: boolean;
}

export interface NetworkConnection {
  protocol: 'TCP' | 'UDP';
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  remoteHost?: string;
  state: 'ESTABLISHED' | 'LISTENING' | 'TIME_WAIT' | 'CLOSE_WAIT';
  pid: number;
  processName: string;
  isSuspicious: boolean;
}

export interface Endpoint {
  id: string;
  hostname: string;
  ipAddress: string;
  os: string;
  loggedInUser: string;
  agentStatus: EndpointStatus;
  agentVersion: string;
  lastHeartbeat: string;
  riskScore: number;
  activeIncidentsCount: number;
  cpuUsage: number;
  ramUsage: number;
  diskUsage: number;
  systemInfo: {
    domain: string;
    architecture: string;
    uptime: string;
    sysmonVersion: string;
    lastScan: string;
  };
  runningProcesses: ProcessItem[];
  networkConnections: NetworkConnection[];
  isIsolated?: boolean;
}

export interface SecurityEvent {
  id: string;
  timestamp: string;
  eventId: number;
  category: EventCategory;
  hostname: string;
  endpointId: string;
  processName: string;
  processId: number;
  parentProcessName?: string;
  parentProcessId?: number;
  commandLine: string;
  imagePath: string;
  user: string;
  severity: SeverityLevel;
  associatedRuleId?: string;
  associatedRuleName?: string;
  mitreTechniqueId?: string;
  mitreTechniqueName?: string;
  rawDetails?: Record<string, any>;
  isSimulated?: boolean;
}

export interface SigmaRule {
  id: string;
  ruleId: string;
  title: string;
  description: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  mitreTechniqueId: string;
  mitreTechniqueName: string;
  mitreTactic: string;
  logSource: string;
  status: 'Active' | 'Disabled' | 'Testing';
  triggerCount: number;
  sigmaYaml: string;
  detectionLogic: string;
  author?: string;
  dateAdded: string;
  tags: string[];
}

export interface InvestigationNote {
  id: string;
  author?: string;
  timestamp: string;
  content: string;
}

export interface SecurityIncident {
  id: string;
  incidentNumber: string;
  title: string;
  description: string;
  endpointId: string;
  hostname: string;
  severity: SeverityLevel;
  riskScore: number;
  status: IncidentStatus;
  firstObserved: string;
  lastObserved: string;
  correlatedEventIds: string[];
  correlatedRuleIds: string[];
  mitreTechniques: { id: string; name: string; tactic: string }[];
  rootCauseHypothesis?: string;
  analystAssigned: string;
  correlationReason: string;
  notes: InvestigationNote[];
  isSimulated?: boolean;
}

export interface ProcessNode {
  processId: number;
  parentProcessId: number;
  processName: string;
  imagePath: string;
  commandLine: string;
  startTime: string;
  isSuspicious: boolean;
  threatLevel?: SeverityLevel | 'Benign';
  associatedEventIds: string[];
  children?: ProcessNode[];
}

export interface ForensicEvidence {
  id: string;
  evidenceId: string;
  incidentId: string;
  endpointId: string;
  hostname: string;
  evidenceType: EvidenceCategory;
  fileName: string;
  filePath: string;
  collectionTimestamp: string;
  sha256Hash: string;
  integrityStatus: 'Verified (SHA-256 Match)' | 'Integrity Check Pending' | 'Tampered';
  collectionSource: string;
  fileSize: string;
  isSimulatedDemoValue: boolean;
  artifactNotes?: string;
}

export interface TimelineEvent {
  id: string;
  timestamp: string;
  title: string;
  description: string;
  phase: string;
  severity: SeverityLevel;
  mitreTechnique?: string;
  processName?: string;
  pid?: number;
  eventRefId?: string;
}

export interface SimulationStep {
  stepIndex: number;
  timestampOffsetSec: number;
  title: string;
  description: string;
  eventCategory: EventCategory;
  processName: string;
  commandLine: string;
  triggerRuleId?: string;
  severity: SeverityLevel;
  mitreTechniqueId?: string;
  mitreTechniqueName?: string;
  correlatedIntoIncident?: boolean;
  generatesEvidence?: boolean;
  evidenceMeta?: {
    type: EvidenceCategory;
    fileName: string;
    filePath: string;
    fileSize: string;
  };
  processTreeNode?: ProcessNode;
}

export interface SimulationScenario {
  id: string;
  name: string;
  description: string;
  mitreTechnique: string;
  mitreTactic: string;
  expectedSeverity: SeverityLevel;
  targetEndpointId: string;
  targetHostname: string;
  steps: SimulationStep[];
  expectedSigmaRules: string[];
  expectedEvidenceSummary: string;
}
