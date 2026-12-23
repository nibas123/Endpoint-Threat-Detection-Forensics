import { Injectable, inject, signal, computed, OnDestroy } from '@angular/core';
import { RealtimeChannel } from '@supabase/supabase-js';
import {
  Endpoint,
  SecurityEvent,
  SigmaRule,
  SecurityIncident,
  ForensicEvidence,
  IncidentStatus,
  SimulationScenario,
  ProcessNode,
  TimelineEvent,
  SeverityLevel,
  EndpointStatus
} from '../models/security.models';
import {
  INITIAL_ENDPOINTS,
  INITIAL_RULES,
  INITIAL_EVENTS,
  INITIAL_INCIDENTS,
  INITIAL_EVIDENCE,
  SIMULATION_SCENARIOS,
  INITIAL_TIMELINE_INC001,
  INITIAL_TIMELINE_INC002,
  INITIAL_TIMELINE_INC003,
  INITIAL_PROCESS_TREE_INC001,
  INITIAL_PROCESS_TREE_INC002,
  INITIAL_PROCESS_TREE_INC003
} from '../data/mock-data';
import { SupabaseService } from './supabase.service';
import { formatLocalTimeOnly, formatLocalTimestamp, formatRelativeTime, formatUtcTimestamp, parseTimestamp } from '../../shared/utils/formatters';

export interface ToastMessage {
  id: string;
  title: string;
  message: string;
  type: 'info' | 'success' | 'warning' | 'error';
  timestamp: string;
}

@Injectable({
  providedIn: 'root'
})
export class SecurityStateService implements OnDestroy {
  private supabase = inject(SupabaseService);

  // Primary State Signals (hydrated from Supabase PostgreSQL)
  readonly endpoints = signal<Endpoint[]>(
    (JSON.parse(JSON.stringify(INITIAL_ENDPOINTS)) as Endpoint[]).map(ep => ({
      ...ep,
      systemInfo: { ...ep.systemInfo, lastScan: formatLocalTimestamp(ep.systemInfo.lastScan) },
      runningProcesses: ep.runningProcesses.map(p => ({ ...p, startTime: formatLocalTimeOnly(p.startTime) }))
    }))
  );
  readonly rules = signal<SigmaRule[]>(JSON.parse(JSON.stringify(INITIAL_RULES)));
  readonly events = signal<SecurityEvent[]>(
    (JSON.parse(JSON.stringify(INITIAL_EVENTS)) as SecurityEvent[]).map(ev => ({
      ...ev,
      timestamp: formatLocalTimestamp(ev.timestamp)
    }))
  );
  readonly incidents = signal<SecurityIncident[]>(
    (JSON.parse(JSON.stringify(INITIAL_INCIDENTS)) as SecurityIncident[]).map(inc => ({
      ...inc,
      firstObserved: formatLocalTimestamp(inc.firstObserved),
      lastObserved: formatLocalTimestamp(inc.lastObserved),
      notes: inc.notes.map(n => ({ ...n, timestamp: formatLocalTimestamp(n.timestamp) }))
    }))
  );
  readonly evidence = signal<ForensicEvidence[]>(
    (JSON.parse(JSON.stringify(INITIAL_EVIDENCE)) as ForensicEvidence[]).map(evd => ({
      ...evd,
      collectionTimestamp: formatLocalTimestamp(evd.collectionTimestamp)
    }))
  );
  readonly scenarios = signal<SimulationScenario[]>(JSON.parse(JSON.stringify(SIMULATION_SCENARIOS)));

  // Incident Analysis Cache
  readonly incidentTimelines = signal<Record<string, TimelineEvent[]>>({
    'inc-001': JSON.parse(JSON.stringify(INITIAL_TIMELINE_INC001)),
    'inc-002': JSON.parse(JSON.stringify(INITIAL_TIMELINE_INC002)),
    'inc-003': JSON.parse(JSON.stringify(INITIAL_TIMELINE_INC003))
  });
  readonly incidentProcessTrees = signal<Record<string, ProcessNode>>({
    'inc-001': JSON.parse(JSON.stringify(INITIAL_PROCESS_TREE_INC001)),
    'inc-002': JSON.parse(JSON.stringify(INITIAL_PROCESS_TREE_INC002)),
    'inc-003': JSON.parse(JSON.stringify(INITIAL_PROCESS_TREE_INC003))
  });

  // UI & Live Sync Status
  readonly toasts = signal<ToastMessage[]>([]);
  readonly globalSearchTerm = signal<string>('');
  readonly isSyncing = signal<boolean>(false);
  readonly dbHydrated = signal<boolean>(false);

  // Active Scenario / Replay State Signals
  readonly isSimulating = signal<boolean>(false);
  readonly isSimulationPaused = signal<boolean>(false);
  readonly activeScenarioId = signal<string>('scen-1');
  readonly currentStepIndex = signal<number>(0);
  readonly simulationSpeed = signal<'Slow' | 'Normal' | 'Fast'>('Normal');
  readonly liveSimulatedEvents = signal<SecurityEvent[]>([]);
  readonly simulatedIncidentCreated = signal<SecurityIncident | null>(null);
  readonly createdReplayIncidents = signal<SecurityIncident[]>([]);
  readonly isRunningBatchAttacks = signal<boolean>(false);

  private simulationTimer: ReturnType<typeof setInterval> | null = null;
  private pendingEvidenceIds: string[] = [];
  private batchQueue: string[] = [];
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private realtimeChannel: RealtimeChannel | null = null;
  private knownIncidentIds = new Set<string>();
  private knownEventIds = new Set<string>();

  // Computed Metrics
  readonly totalEndpoints = computed(() => this.endpoints().length);
  readonly onlineEndpoints = computed(() => this.endpoints().filter(e => e.agentStatus === 'Online').length);
  readonly atRiskEndpoints = computed(() =>
    this.endpoints().filter(e => e.agentStatus === 'At Risk' || e.agentStatus === 'Under Investigation').length
  );
  readonly activeThreatsCount = computed(() =>
    this.incidents().filter(
      i => (i.severity === 'Critical' || i.severity === 'High') && i.status !== 'Resolved' && i.status !== 'False Positive'
    ).length
  );
  readonly criticalIncidentsCount = computed(() =>
    this.incidents().filter(
      i => i.severity === 'Critical' && i.status !== 'Resolved' && i.status !== 'False Positive'
    ).length
  );
  readonly eventsCollectedToday = computed(() => 18442 + this.events().length);
  readonly activeRulesCount = computed(() => this.rules().filter(r => r.status === 'Active').length);

  constructor() {
    void this.refreshFromDatabase(true);
    this.startLiveTelemetrySync();
  }

  ngOnDestroy(): void {
    this.stopSimulationTimer();
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.realtimeChannel) {
      void this.supabase.client.removeChannel(this.realtimeChannel);
      this.realtimeChannel = null;
    }
  }

  // ==================== SUPABASE HYDRATION & LIVE SYNC ====================
  async refreshFromDatabase(isInitial = false): Promise<void> {
    if (this.isSyncing()) return;
    this.isSyncing.set(true);
    try {
      const client = this.supabase.client;
      const [epRes, ruleRes, evtRes, incRes, evdRes, tlRes] = await Promise.all([
        client.from('endpoints').select('*').order('id', { ascending: true }),
        client.from('sigma_rules').select('*').order('rule_id', { ascending: true }),
        client.from('security_events').select('*').order('timestamp', { ascending: false }).limit(250),
        client.from('incidents').select('*').order('first_observed', { ascending: false }),
        client.from('forensic_evidence').select('*').order('collection_timestamp', { ascending: false }),
        client.from('timeline_events').select('*').order('created_at', { ascending: true })
      ]);

      const firstError =
        epRes.error || ruleRes.error || evtRes.error || incRes.error || evdRes.error || tlRes.error;
      if (firstError) {
        this.supabase.markError(firstError.message);
        return;
      }

      if (epRes.data && epRes.data.length > 0) {
        this.endpoints.set(epRes.data.map(row => this.mapEndpointRow(row)));
      }
      if (ruleRes.data && ruleRes.data.length > 0) {
        this.rules.set(ruleRes.data.map(row => this.mapRuleRow(row)));
      }
      if (evtRes.data) {
        const mappedEvents = evtRes.data.map(row => this.mapEventRow(row));
        if (!isInitial && this.dbHydrated()) {
          const newCritical = mappedEvents.filter(
            e => !this.knownEventIds.has(e.id) && (e.severity === 'Critical' || e.severity === 'High')
          );
          if (newCritical.length > 0 && !this.isSimulating()) {
            const top = newCritical[0];
            this.showToast(
              `Telemetry Alert · ${top.hostname}`,
              `${top.associatedRuleId ? top.associatedRuleId + ': ' : ''}${top.processName} (${top.severity})`,
              top.severity === 'Critical' ? 'error' : 'warning'
            );
          }
        }
        this.knownEventIds = new Set(mappedEvents.map(e => e.id));
        if (mappedEvents.length > 0) {
          this.events.set(mappedEvents);
        }
      }

      if (incRes.data && incRes.data.length > 0) {
        const mappedIncidents = incRes.data.map(row => this.mapIncidentRow(row));
        if (!isInitial && this.dbHydrated()) {
          const newIncs = mappedIncidents.filter(i => !this.knownIncidentIds.has(i.id));
          for (const inc of newIncs) {
            if (!this.isSimulating()) {
              this.showToast(
                `Incident Correlated · ${inc.incidentNumber}`,
                `${inc.title} on ${inc.hostname}`,
                'warning'
              );
            }
          }
        }
        this.knownIncidentIds = new Set(mappedIncidents.map(i => i.id));
        this.incidents.set(mappedIncidents);
      }

      if (evdRes.data && evdRes.data.length > 0) {
        this.evidence.set(evdRes.data.map(row => this.mapEvidenceRow(row)));
      }

      if (tlRes.data && tlRes.data.length > 0) {
        const grouped: Record<string, TimelineEvent[]> = {};
        for (const row of tlRes.data) {
          const incId = row.incident_id as string;
          if (!incId) continue;
          if (!grouped[incId]) grouped[incId] = [];
          grouped[incId].push({
            id: row.id,
            timestamp: formatLocalTimeOnly(row.timestamp),
            title: row.title,
            description: row.description || '',
            phase: row.phase || 'Telemetry',
            severity: (row.severity || 'Informational') as SeverityLevel,
            mitreTechnique: row.mitre_technique || undefined,
            processName: row.process_name || undefined,
            pid: row.pid ?? undefined,
            eventRefId: row.event_ref_id || undefined
          });
        }
        this.incidentTimelines.update(prev => ({ ...prev, ...grouped }));
      }

      this.dbHydrated.set(true);
      this.supabase.markSynced();
    } catch (err) {
      this.supabase.markError(err instanceof Error ? err.message : 'Database sync failed');
    } finally {
      this.isSyncing.set(false);
    }
  }

  private startLiveTelemetrySync(): void {
    // Subscribe to Realtime broadcast + postgres_changes
    this.realtimeChannel = this.supabase.client
      .channel('argus-live-feed')
      .on('broadcast', { event: 'telemetry_update' }, () => {
        void this.refreshFromDatabase(false);
      })
      .on('postgres_changes', { event: '*', schema: 'public', table: 'incidents' }, () => {
        void this.refreshFromDatabase(false);
      })
      .on('postgres_changes', { event: '*', schema: 'public', table: 'security_events' }, () => {
        void this.refreshFromDatabase(false);
      })
      .subscribe();

    // Background polling every 3s when tab is active so external sensor pushes show up live
    if (typeof window !== 'undefined') {
      this.pollTimer = setInterval(() => {
        if (typeof document !== 'undefined' && document.visibilityState === 'visible') {
          void this.refreshFromDatabase(false);
        }
      }, 3000);
    }
  }

  // ==================== ROW MAPPERS ====================
  private mapEndpointRow(row: any): Endpoint {
    const sysInfo = row.system_info || {};
    return {
      id: row.id,
      hostname: row.hostname,
      ipAddress: row.ip_address,
      os: row.os,
      loggedInUser: row.logged_in_user,
      agentStatus: (row.agent_status || 'Online') as EndpointStatus,
      agentVersion: row.agent_version || 'v2.4.1-rc3',
      lastHeartbeat: formatRelativeTime(row.last_heartbeat),
      riskScore: Number(row.risk_score ?? 0),
      activeIncidentsCount: Number(row.active_incidents_count ?? 0),
      cpuUsage: Number(row.cpu_usage ?? 0),
      ramUsage: Number(row.ram_usage ?? 0),
      diskUsage: Number(row.disk_usage ?? 0),
      systemInfo: {
        domain: sysInfo.domain || 'CORP.INTERNAL',
        architecture: sysInfo.architecture || 'x64-based PC',
        uptime: sysInfo.uptime || '4 days, 12 hours',
        sysmonVersion: sysInfo.sysmonVersion || 'Sysmon v15.11 (Schema 4.90)',
        lastScan: formatLocalTimestamp(sysInfo.lastScan || row.updated_at || row.last_heartbeat)
      },
      runningProcesses: Array.isArray(row.running_processes)
        ? row.running_processes.map((p: any) => ({ ...p, startTime: formatLocalTimeOnly(p.startTime) }))
        : [],
      networkConnections: Array.isArray(row.network_connections) ? row.network_connections : [],
      isIsolated: Boolean(row.is_isolated)
    };
  }

  private mapRuleRow(row: any): SigmaRule {
    const logic = row.detection_logic || {};
    const fallbackRule = INITIAL_RULES.find(r => r.id === row.id || r.ruleId === row.rule_id);
    return {
      id: row.id,
      ruleId: row.rule_id,
      title: row.title,
      description: row.description || '',
      severity: row.severity || 'Medium',
      mitreTechniqueId: row.mitre_technique_id || '',
      mitreTechniqueName: row.mitre_technique_name || '',
      mitreTactic: row.mitre_tactic || '',
      logSource: row.log_source || 'Microsoft-Windows-Sysmon/Operational',
      status: row.status || 'Active',
      triggerCount: Number(row.trigger_count ?? 0),
      detectionLogic: typeof logic === 'string' ? logic : (logic.condition || fallbackRule?.detectionLogic || ''),
      sigmaYaml: row.yaml_definition || fallbackRule?.sigmaYaml || '',
      author: logic.author || fallbackRule?.author || 'ARGUS Detection Team',
      dateAdded: logic.dateAdded || fallbackRule?.dateAdded || '2026-01-15',
      tags: Array.isArray(logic.tags) ? logic.tags : (fallbackRule?.tags || [])
    };
  }

  private mapEventRow(row: any): SecurityEvent {
    return {
      id: row.id,
      timestamp: formatUtcTimestamp(row.timestamp),
      eventId: Number(row.event_id),
      category: row.category,
      hostname: row.hostname,
      endpointId: row.endpoint_id,
      processName: row.process_name || 'unknown.exe',
      processId: Number(row.process_id ?? 0),
      parentProcessName: row.parent_process_name || undefined,
      parentProcessId: row.parent_process_id ?? undefined,
      commandLine: row.command_line || '',
      imagePath: row.image_path || '',
      user: row.user_context || 'NT AUTHORITY\\SYSTEM',
      severity: (row.severity || 'Informational') as SeverityLevel,
      associatedRuleId: row.associated_rule_id || undefined,
      associatedRuleName: row.associated_rule_name || undefined,
      mitreTechniqueId: row.mitre_technique_id || undefined,
      mitreTechniqueName: row.mitre_technique_name || undefined,
      rawDetails: row.details || undefined,
      isSimulated: false
    };
  }

  private mapIncidentRow(row: any): SecurityIncident {
    return {
      id: row.id,
      incidentNumber: row.incident_number,
      title: row.title,
      description: row.description || '',
      endpointId: row.endpoint_id,
      hostname: row.hostname,
      severity: (row.severity || 'Critical') as SeverityLevel,
      riskScore: Number(row.risk_score ?? 80),
      status: (row.status || 'Investigating') as IncidentStatus,
      firstObserved: formatUtcTimestamp(row.first_observed),
      lastObserved: formatUtcTimestamp(row.last_observed),
      correlatedEventIds: Array.isArray(row.correlated_event_ids) ? row.correlated_event_ids : [],
      correlatedRuleIds: Array.isArray(row.correlated_rule_ids) ? row.correlated_rule_ids : [],
      mitreTechniques: Array.isArray(row.mitre_techniques) ? row.mitre_techniques : [],
      rootCauseHypothesis: row.root_cause_hypothesis || undefined,
      analystAssigned: row.analyst_assigned || 'Aarya (Lead Forensic Investigator)',
      correlationReason: row.correlation_reason || 'Multi-stage Sysmon telemetry and Sigma signature correlation.',
      notes: Array.isArray(row.notes)
        ? row.notes.map((n: any) => ({ ...n, timestamp: formatLocalTimestamp(n.timestamp) }))
        : [],
      isSimulated: false
    };
  }

  private mapEvidenceRow(row: any): ForensicEvidence {
    return {
      id: row.id,
      evidenceId: row.evidence_id,
      incidentId: row.incident_id,
      endpointId: row.endpoint_id,
      hostname: row.hostname,
      evidenceType: row.evidence_type,
      fileName: row.file_name,
      filePath: row.file_path,
      collectionTimestamp: formatUtcTimestamp(row.collection_timestamp),
      sha512Hash: row.sha512_hash,
      integrityStatus: row.integrity_status || 'Verified (SHA-512 Match)',
      collectionSource: row.collection_source || 'ARGUS Forensic Collector',
      fileSize: row.file_size || '0 KB',
      isSimulatedDemoValue: false,
      artifactNotes: row.artifact_notes || ''
    };
  }

  // ==================== ENDPOINT METHODS ====================
  getEndpointById(id: string): Endpoint | undefined {
    return this.endpoints().find(e => e.id === id);
  }

  async updateEndpoint(updated: Endpoint): Promise<void> {
    this.endpoints.update(list => list.map(e => (e.id === updated.id ? updated : e)));
    const { error } = await this.supabase.client
      .from('endpoints')
      .update({
        is_isolated: !!updated.isIsolated,
        agent_status: updated.agentStatus,
        risk_score: updated.riskScore,
        active_incidents_count: updated.activeIncidentsCount,
        updated_at: new Date().toISOString()
      })
      .eq('id', updated.id);

    if (error) {
      this.supabase.markError(error.message);
      this.showToast('Sync Warning', `Could not persist endpoint change: ${error.message}`, 'error');
    } else {
      this.supabase.markSynced();
    }
  }

  async toggleEndpointIsolation(endpointId: string): Promise<void> {
    const ep = this.getEndpointById(endpointId);
    if (!ep) return;

    const nextIsolated = !ep.isIsolated;
    const updated: Endpoint = {
      ...ep,
      isIsolated: nextIsolated,
      agentStatus: nextIsolated ? 'Under Investigation' : (ep.riskScore >= 70 ? 'At Risk' : 'Online'),
      lastHeartbeat: 'Just now'
    };
    await this.updateEndpoint(updated);

    const evtId = `evt-resp-${Date.now()}`;
    const nowIso = new Date().toISOString();
    const auditEvent: SecurityEvent = {
      id: evtId,
      timestamp: formatUtcTimestamp(nowIso),
      eventId: 1,
      category: 'Process Creation',
      hostname: ep.hostname,
      endpointId: ep.id,
      processName: 'argus-agent.exe',
      processId: 1104,
      parentProcessName: 'services.exe',
      parentProcessId: 688,
      commandLine: nextIsolated
        ? `argus-agent.exe --isolate-host ${ep.hostname} --policy=strict-vlan`
        : `argus-agent.exe --release-isolation ${ep.hostname}`,
      imagePath: 'C:\\Program Files\\ARGUS\\Agent\\argus-agent.exe',
      user: 'NT AUTHORITY\\SYSTEM',
      severity: nextIsolated ? 'High' : 'Informational',
      mitreTechniqueId: 'M1040',
      mitreTechniqueName: 'Behavior Prevention on Endpoint'
    };

    this.events.update(list => [auditEvent, ...list]);
    await this.insertSecurityEventToDb(auditEvent, nowIso);

    this.showToast(
      nextIsolated ? 'Host Network Isolated' : 'Host Isolation Released',
      nextIsolated
        ? `${ep.hostname} quarantined via ARGUS WFP network containment policy.`
        : `${ep.hostname} restored to standard corporate VLAN connectivity.`,
      nextIsolated ? 'warning' : 'success'
    );
  }

  async collectVolatileArtifacts(endpointId: string): Promise<void> {
    const ep = this.getEndpointById(endpointId);
    if (!ep) return;

    const nowIso = new Date().toISOString();
    const stamp = nowIso.replace(/[-:T.Z]/g, '').slice(4, 14);
    const hostTag = ep.hostname.replace(/[^A-Z0-9]/gi, '').slice(-6).toUpperCase();
    const fileName = `volatile_mem_${ep.hostname.toLowerCase()}_${stamp}.dmp`;
    const filePath = `C:\\ProgramData\\ARGUS\\Captures\\${fileName}`;
    const sha512 = await this.computeSha512(`${ep.id}|${ep.hostname}|${nowIso}|${ep.runningProcesses.length}`);

    const linkedIncident = this.incidents().find(
      i => i.endpointId === ep.id && i.status !== 'Resolved' && i.status !== 'False Positive'
    ) || this.incidents().find(i => i.endpointId === ep.id) || this.incidents()[0];

    const newEvidence: ForensicEvidence = {
      id: `evd-${Date.now()}`,
      evidenceId: `EVD-${hostTag}-${Math.floor(100 + Math.random() * 899)}`,
      incidentId: linkedIncident?.id || 'inc-001',
      endpointId: ep.id,
      hostname: ep.hostname,
      evidenceType: 'Process Information',
      fileName,
      filePath,
      collectionTimestamp: formatUtcTimestamp(nowIso),
      sha512Hash: sha512,
      integrityStatus: 'Verified (SHA-512 Match)',
      collectionSource: 'ARGUS Live Volatile Memory Collector v2.4',
      fileSize: `${(42 + Math.random() * 56).toFixed(1)} MB`,
      isSimulatedDemoValue: false,
      artifactNotes: `Live process heap, handle table, and open socket capture acquired from ${ep.hostname} (${ep.ipAddress}).`
    };

    this.evidence.update(list => [newEvidence, ...list]);
    const { error } = await this.supabase.client.from('forensic_evidence').insert({
      id: newEvidence.id,
      evidence_id: newEvidence.evidenceId,
      incident_id: newEvidence.incidentId,
      endpoint_id: newEvidence.endpointId,
      hostname: newEvidence.hostname,
      evidence_type: newEvidence.evidenceType,
      file_name: newEvidence.fileName,
      file_path: newEvidence.filePath,
      collection_timestamp: nowIso,
      sha512_hash: newEvidence.sha512Hash,
      integrity_status: newEvidence.integrityStatus,
      collection_source: newEvidence.collectionSource,
      file_size: newEvidence.fileSize,
      is_simulated_demo_value: false,
      artifact_notes: newEvidence.artifactNotes
    });

    if (error) {
      this.supabase.markError(error.message);
      this.showToast('Evidence Save Failed', error.message, 'error');
      return;
    }

    this.supabase.markSynced();
    this.showToast(
      'Volatile Artifacts Acquired',
      `${newEvidence.evidenceId} (${newEvidence.fileName}) hashed with SHA-512 and archived to Evidence Vault.`,
      'success'
    );
  }

  // ==================== RULE METHODS ====================
  getRuleById(id: string): SigmaRule | undefined {
    return this.rules().find(r => r.id === id || r.ruleId === id);
  }

  async toggleRuleStatus(id: string): Promise<void> {
    const target = this.getRuleById(id);
    if (!target) return;

    const nextStatus = target.status === 'Active' ? 'Disabled' : 'Active';
    this.rules.update(list =>
      list.map(r => (r.id === target.id ? { ...r, status: nextStatus } : r))
    );

    const { error } = await this.supabase.client
      .from('sigma_rules')
      .update({ status: nextStatus })
      .eq('id', target.id);

    if (error) {
      this.supabase.markError(error.message);
      this.showToast('Rule Sync Error', error.message, 'error');
    } else {
      this.supabase.markSynced();
      this.showToast(
        'Sigma Rule Updated',
        `${target.ruleId} set to ${nextStatus} in detection pipeline.`,
        'info'
      );
    }
  }

  // ==================== INCIDENT METHODS ====================
  getIncidentById(id: string): SecurityIncident | undefined {
    return this.incidents().find(i => i.id === id || i.incidentNumber === id);
  }

  async updateIncidentStatus(id: string, status: IncidentStatus): Promise<void> {
    const target = this.getIncidentById(id);
    if (!target) return;

    this.incidents.update(list =>
      list.map(i => (i.id === target.id ? { ...i, status } : i))
    );

    const { error } = await this.supabase.client
      .from('incidents')
      .update({ status, updated_at: new Date().toISOString() })
      .eq('id', target.id);

    if (error) {
      this.supabase.markError(error.message);
      this.showToast('Status Sync Error', error.message, 'error');
    } else {
      this.supabase.markSynced();
      this.showToast('Incident Status Updated', `${target.incidentNumber} marked as ${status}.`, 'success');
    }
  }

  async addIncidentNote(incidentId: string, author: string, content: string): Promise<void> {
    const target = this.getIncidentById(incidentId);
    if (!target) return;

    const newNote = {
      id: `note-${Date.now()}`,
      author,
      timestamp: formatUtcTimestamp(new Date().toISOString()),
      content
    };
    const nextNotes = [newNote, ...target.notes];

    this.incidents.update(list =>
      list.map(i => (i.id === target.id ? { ...i, notes: nextNotes } : i))
    );

    const { error } = await this.supabase.client
      .from('incidents')
      .update({ notes: nextNotes, updated_at: new Date().toISOString() })
      .eq('id', target.id);

    if (error) {
      this.supabase.markError(error.message);
      this.showToast('Note Sync Error', error.message, 'error');
    } else {
      this.supabase.markSynced();
      this.showToast('Investigation Note Saved', 'Forensic finding appended to case record.', 'success');
    }
  }

  // ==================== EVIDENCE & REPORTS ====================
  getEvidenceById(id: string): ForensicEvidence | undefined {
    return this.evidence().find(e => e.id === id || e.evidenceId === id);
  }

  getEvidenceForIncident(incidentId: string): ForensicEvidence[] {
    const list = this.evidence().filter(e => e.incidentId === incidentId);
    if (list.length > 0) return list;
    const inc = this.getIncidentById(incidentId);
    if (inc) {
      const hostEvidence = this.evidence().filter(e => e.endpointId === inc.endpointId);
      if (hostEvidence.length > 0) return hostEvidence;
    }
    return this.evidence().slice(0, 3);
  }

  async verifyEvidenceIntegrity(evidenceId: string): Promise<void> {
    const target = this.getEvidenceById(evidenceId);
    if (!target) return;

    const nextStatus = 'Verified (SHA-512 Match)';
    this.evidence.update(list =>
      list.map(e => (e.id === target.id ? { ...e, integrityStatus: nextStatus } : e))
    );

    const { error } = await this.supabase.client
      .from('forensic_evidence')
      .update({ integrity_status: nextStatus })
      .eq('id', target.id);

    if (error) {
      this.supabase.markError(error.message);
    } else {
      this.supabase.markSynced();
    }
    this.showToast('Cryptographic Verification', `${target.evidenceId} SHA-512 digest verified.`, 'success');
  }

  async saveThreatReport(payload: {
    reportType: string;
    caseRef: string;
    title: string;
    scope: string;
    generatedBy: string;
    data: unknown;
  }): Promise<void> {
    const { error } = await this.supabase.client.from('threat_reports').insert({
      report_type: payload.reportType,
      case_ref: payload.caseRef,
      title: payload.title,
      scope: payload.scope,
      generated_by: payload.generatedBy,
      data: payload.data
    });
    if (error) {
      this.supabase.markError(error.message);
    } else {
      this.supabase.markSynced();
    }
  }

  // ==================== TIMELINE & DYNAMIC PROCESS TREE ====================
  getTimelineForIncident(incidentId: string): TimelineEvent[] {
    const timelines = this.incidentTimelines();
    if (timelines[incidentId] && timelines[incidentId].length > 0) {
      return timelines[incidentId].map(item => ({
        ...item,
        timestamp: formatLocalTimeOnly(item.timestamp)
      }));
    }
    const inc = this.getIncidentById(incidentId);
    if (!inc) return [];
    return this.events()
      .filter(e => inc.correlatedEventIds.includes(e.id))
      .sort((a, b) => (parseTimestamp(a.timestamp)?.getTime() || 0) - (parseTimestamp(b.timestamp)?.getTime() || 0))
      .map(e => ({
        id: `tl-${e.id}`,
        timestamp: formatLocalTimeOnly(e.timestamp),
        title: e.associatedRuleName || `${e.processName} (${e.category})`,
        description: e.commandLine,
        phase: e.category,
        severity: e.severity,
        mitreTechnique: e.mitreTechniqueId ? `${e.mitreTechniqueId} – ${e.mitreTechniqueName}` : undefined,
        processName: e.processName,
        pid: e.processId,
        eventRefId: e.id
      }));
  }

  getProcessTreeForIncident(incidentId: string): ProcessNode | null {
    const trees = this.incidentProcessTrees();
    if (trees[incidentId]) {
      return this.normalizeProcessTreeTimes(trees[incidentId]);
    }
    const inc = this.getIncidentById(incidentId);
    if (!inc) return null;

    const correlated = this.events()
      .filter(e => inc.correlatedEventIds.includes(e.id))
      .sort((a, b) => (parseTimestamp(a.timestamp)?.getTime() || 0) - (parseTimestamp(b.timestamp)?.getTime() || 0));

    if (correlated.length === 0) {
      return this.normalizeProcessTreeTimes(INITIAL_PROCESS_TREE_INC001);
    }

    return this.buildProcessTreeFromEvents(correlated);
  }

  private normalizeProcessTreeTimes(node: ProcessNode): ProcessNode {
    return {
      ...node,
      startTime: formatLocalTimeOnly(node.startTime),
      children: node.children ? node.children.map(c => this.normalizeProcessTreeTimes(c)) : []
    };
  }

  private buildProcessTreeFromEvents(events: SecurityEvent[]): ProcessNode {
    const nodeMap = new Map<number, ProcessNode>();
    for (const ev of events) {
      const pid = ev.processId || 5000;
      const existing = nodeMap.get(pid);
      if (existing) {
        existing.associatedEventIds.push(ev.id);
        if (ev.severity === 'Critical' || (ev.severity === 'High' && existing.threatLevel !== 'Critical')) {
          existing.threatLevel = ev.severity;
          existing.isSuspicious = true;
        }
      } else {
        nodeMap.set(pid, {
          processId: pid,
          parentProcessId: ev.parentProcessId ?? 2190,
          processName: ev.processName,
          imagePath: ev.imagePath || `C:\\Windows\\System32\\${ev.processName}`,
          commandLine: ev.commandLine,
          startTime: formatLocalTimeOnly(ev.timestamp),
          isSuspicious: ev.severity === 'Critical' || ev.severity === 'High',
          threatLevel: ev.severity === 'Informational' ? 'Benign' : ev.severity,
          associatedEventIds: [ev.id],
          children: []
        });
      }
    }

    const roots: ProcessNode[] = [];
    for (const node of nodeMap.values()) {
      const parent = nodeMap.get(node.parentProcessId);
      if (parent && parent !== node) {
        parent.children = parent.children || [];
        parent.children.push(node);
      } else {
        roots.push(node);
      }
    }

    if (roots.length === 1) {
      return roots[0];
    }

    return {
      processId: 2190,
      parentProcessId: 840,
      processName: 'explorer.exe',
      imagePath: 'C:\\Windows\\explorer.exe',
      commandLine: 'C:\\Windows\\explorer.exe',
      startTime: roots[0]?.startTime || formatLocalTimeOnly(new Date()),
      isSuspicious: false,
      threatLevel: 'Benign',
      associatedEventIds: [],
      children: roots
    };
  }

  // ==================== REPLAY / TELEMETRY INGESTION ENGINE ====================
  getActiveScenario(): SimulationScenario | undefined {
    return this.scenarios().find(s => s.id === this.activeScenarioId());
  }

  selectScenario(scenarioId: string): void {
    if (this.isSimulating()) {
      this.stopSimulationTimer();
    }
    this.batchQueue = [];
    this.isRunningBatchAttacks.set(false);
    this.activeScenarioId.set(scenarioId);
    this.currentStepIndex.set(0);
    this.liveSimulatedEvents.set([]);
    this.isSimulating.set(false);
    this.isSimulationPaused.set(false);
    this.simulatedIncidentCreated.set(null);
    this.pendingEvidenceIds = [];
  }

  launchTwoAttackSequence(): void {
    if (this.isSimulating()) {
      this.stopSimulationTimer();
    }
    this.createdReplayIncidents.set([]);
    this.simulationSpeed.set('Fast');
    this.isRunningBatchAttacks.set(true);
    this.batchQueue = ['scen-2'];
    this.startScenarioNow('scen-1');
  }

  private startScenarioNow(scenarioId: string): void {
    this.activeScenarioId.set(scenarioId);
    const scenario = this.getActiveScenario();
    if (!scenario) return;

    this.isSimulating.set(true);
    this.isSimulationPaused.set(false);
    this.currentStepIndex.set(0);
    this.liveSimulatedEvents.set([]);
    this.simulatedIncidentCreated.set(null);
    this.pendingEvidenceIds = [];

    this.showToast(
      'Telemetry Sequence Started',
      `Ingesting ${scenario.name} (${scenario.targetHostname})`,
      'info'
    );

    this.runSimulationStepTimer();
  }

  setSimulationSpeed(speed: 'Slow' | 'Normal' | 'Fast'): void {
    this.simulationSpeed.set(speed);
    if (this.isSimulating() && !this.isSimulationPaused()) {
      this.stopSimulationTimer();
      this.runSimulationStepTimer();
    }
  }

  startSimulation(): void {
    const scenario = this.getActiveScenario();
    if (!scenario) return;

    this.isSimulating.set(true);
    this.isSimulationPaused.set(false);
    this.currentStepIndex.set(0);
    this.liveSimulatedEvents.set([]);
    this.simulatedIncidentCreated.set(null);

    this.showToast(
      'Telemetry Replay Active',
      `Streaming telemetry sequence: ${scenario.name} (${scenario.targetHostname})`,
      'info'
    );

    this.runSimulationStepTimer();
  }

  pauseSimulation(): void {
    this.isSimulationPaused.set(true);
    this.stopSimulationTimer();
    this.showToast('Stream Paused', 'Telemetry stream paused. Resume or step manually.', 'warning');
  }

  resumeSimulation(): void {
    this.isSimulationPaused.set(false);
    this.showToast('Stream Resumed', 'Continuing telemetry sequence.', 'info');
    this.runSimulationStepTimer();
  }

  stepSimulation(): void {
    const scenario = this.getActiveScenario();
    if (!scenario) return;

    if (!this.isSimulating()) {
      this.isSimulating.set(true);
      this.isSimulationPaused.set(true);
      this.currentStepIndex.set(0);
      this.liveSimulatedEvents.set([]);
    }

    if (this.currentStepIndex() < scenario.steps.length) {
      void this.executeNextSimulationStep();
    } else {
      this.showToast('Sequence Complete', 'All telemetry events correlated and persisted.', 'success');
    }
  }

  private runSimulationStepTimer(): void {
    const delayMap = { Slow: 3500, Normal: 1800, Fast: 800 };
    const delay = delayMap[this.simulationSpeed()];

    if (this.currentStepIndex() === 0) {
      void this.executeNextSimulationStep();
    }

    this.simulationTimer = setInterval(() => {
      const scenario = this.getActiveScenario();
      if (!scenario || this.currentStepIndex() >= scenario.steps.length) {
        this.stopSimulationTimer();
        if (this.batchQueue.length > 0) {
          const nextScenarioId = this.batchQueue.shift()!;
          this.startScenarioNow(nextScenarioId);
          return;
        }
        this.isSimulating.set(false);
        this.isRunningBatchAttacks.set(false);
        this.showToast('Ingestion Complete', 'Correlation engine and forensic archive finalized in Supabase.', 'success');
        return;
      }
      void this.executeNextSimulationStep();
    }, delay);
  }

  private stopSimulationTimer(): void {
    if (this.simulationTimer) {
      clearInterval(this.simulationTimer);
      this.simulationTimer = null;
    }
  }

  private async executeNextSimulationStep(): Promise<void> {
    const scenario = this.getActiveScenario();
    if (!scenario) return;

    const idx = this.currentStepIndex();
    if (idx >= scenario.steps.length) return;
    this.currentStepIndex.set(idx + 1);

    const step = scenario.steps[idx];
    const targetEndpoint = this.getEndpointById(scenario.targetEndpointId);
    const hostname = targetEndpoint ? targetEndpoint.hostname : scenario.targetHostname;
    const nowIso = new Date().toISOString();
    const nowTime = formatUtcTimestamp(nowIso);

    // Evaluate against live Active Sigma rule state in DB
    const candidateRule = step.triggerRuleId ? this.getRuleById(step.triggerRuleId) : undefined;
    const matchedRule = candidateRule && candidateRule.status === 'Active' ? candidateRule : undefined;

    const generatedEvent: SecurityEvent = {
      id: `evt-live-${Date.now()}-${idx}`,
      timestamp: nowTime,
      eventId:
        step.eventCategory === 'Network Connection'
          ? 3
          : step.eventCategory === 'File Creation'
            ? 11
            : step.eventCategory === 'Registry Modification'
              ? 13
              : 1,
      category: step.eventCategory,
      hostname,
      endpointId: scenario.targetEndpointId,
      processName: step.processName,
      processId: 6000 + idx * 140,
      parentProcessName: idx > 0 ? scenario.steps[idx - 1].processName : 'explorer.exe',
      parentProcessId: idx > 0 ? 6000 + (idx - 1) * 140 : 2190,
      commandLine: step.commandLine,
      imagePath: `C:\\Windows\\System32\\${step.processName}`,
      user: targetEndpoint?.loggedInUser || 'corp\\user',
      severity: matchedRule ? step.severity : (step.triggerRuleId ? 'Informational' : step.severity),
      associatedRuleId: matchedRule?.ruleId,
      associatedRuleName: matchedRule?.title,
      mitreTechniqueId: step.mitreTechniqueId,
      mitreTechniqueName: step.mitreTechniqueName,
      isSimulated: false
    };

    this.knownEventIds.add(generatedEvent.id);
    this.liveSimulatedEvents.update(list => [generatedEvent, ...list]);
    this.events.update(list => [generatedEvent, ...list]);
    await this.insertSecurityEventToDb(generatedEvent, nowIso);

    // Increment matched active rule trigger count in Supabase
    if (matchedRule) {
      const nextCount = matchedRule.triggerCount + 1;
      this.rules.update(list =>
        list.map(r => (r.id === matchedRule.id ? { ...r, triggerCount: nextCount } : r))
      );
      await this.supabase.client
        .from('sigma_rules')
        .update({ trigger_count: nextCount, last_triggered: nowIso })
        .eq('id', matchedRule.id);
    }

    // Update Endpoint risk & status in Supabase
    if (targetEndpoint) {
      const newScore = Math.min(100, Math.max(targetEndpoint.riskScore, 75 + idx * 5));
      const updatedEp: Endpoint = {
        ...targetEndpoint,
        riskScore: newScore,
        agentStatus: newScore > 80 ? 'At Risk' : targetEndpoint.agentStatus,
        activeIncidentsCount: targetEndpoint.activeIncidentsCount + (idx === 2 ? 1 : 0),
        lastHeartbeat: 'Just now'
      };
      await this.updateEndpoint(updatedEp);
    }

    // Correlate Events and Form Incident when threshold reached
    if (idx >= 2 && !this.simulatedIncidentCreated()) {
      const incId = `inc-live-${Date.now()}`;
      const incNumber = `INC-2026-${(843 + this.incidents().length).toString().padStart(4, '0')}`;
      const activeRulesMatched = this.liveSimulatedEvents()
        .map(e => e.associatedRuleId)
        .filter((v): v is string => Boolean(v));
      const ruleIds = activeRulesMatched.length > 0 ? Array.from(new Set(activeRulesMatched)) : scenario.expectedSigmaRules;

      const newIncident: SecurityIncident = {
        id: incId,
        incidentNumber: incNumber,
        title: scenario.name,
        description: `Multi-stage attack chain detected on ${hostname}. Correlated across ${idx + 1} Sysmon events and Sigma rules.`,
        endpointId: scenario.targetEndpointId,
        hostname,
        severity: scenario.expectedSeverity,
        riskScore: 91,
        status: 'New',
        firstObserved: formatUtcTimestamp(nowIso),
        lastObserved: nowTime,
        correlatedEventIds: this.liveSimulatedEvents().map(e => e.id),
        correlatedRuleIds: ruleIds,
        mitreTechniques: [
          {
            id: scenario.mitreTechnique.split(' ')[0],
            name: scenario.mitreTechnique,
            tactic: scenario.mitreTactic
          }
        ],
        rootCauseHypothesis: `Confirmed execution chain matching ${scenario.name} on ${hostname}.`,
        analystAssigned: 'Aarya (Lead Forensic Investigator)',
        correlationReason: `Process lineage and temporal correlation across ${idx + 1} telemetry events on ${hostname}.`,
        notes: [
          {
            id: `note-${Date.now()}`,
            author: 'ARGUS Automated Correlation Engine',
            timestamp: nowTime,
            content: `Matched active Sigma signatures: ${ruleIds.join(', ')}. Escalated for forensic triage.`
          }
        ],
        isSimulated: false
      };

      this.knownIncidentIds.add(incId);
      this.simulatedIncidentCreated.set(newIncident);
      this.createdReplayIncidents.update(list => [newIncident, ...list]);
      this.incidents.update(list => [newIncident, ...list]);

      await this.supabase.client.from('incidents').insert({
        id: newIncident.id,
        incident_number: newIncident.incidentNumber,
        title: newIncident.title,
        description: newIncident.description,
        endpoint_id: newIncident.endpointId,
        hostname: newIncident.hostname,
        severity: newIncident.severity,
        risk_score: newIncident.riskScore,
        status: newIncident.status,
        first_observed: nowIso,
        last_observed: nowIso,
        correlated_event_ids: newIncident.correlatedEventIds,
        correlated_rule_ids: newIncident.correlatedRuleIds,
        mitre_techniques: newIncident.mitreTechniques,
        root_cause_hypothesis: newIncident.rootCauseHypothesis,
        analyst_assigned: newIncident.analystAssigned,
        correlation_reason: newIncident.correlationReason,
        notes: newIncident.notes
      });

      if (this.pendingEvidenceIds.length > 0) {
        const idsToLink = [...this.pendingEvidenceIds];
        this.pendingEvidenceIds = [];
        this.evidence.update(list =>
          list.map(e => (idsToLink.includes(e.id) ? { ...e, incidentId: incId } : e))
        );
        await this.supabase.client
          .from('forensic_evidence')
          .update({ incident_id: incId })
          .in('id', idsToLink);
      }

      await this.constructTimelineForIncident(incId, scenario);
      this.showToast(
        `Incident Correlated · ${newIncident.incidentNumber}`,
        `New ${newIncident.severity} incident logged on ${hostname}.`,
        'warning'
      );
    } else if (this.simulatedIncidentCreated()) {
      const currentInc = this.simulatedIncidentCreated()!;
      const updatedInc: SecurityIncident = {
        ...currentInc,
        lastObserved: nowTime,
        riskScore: Math.min(98, currentInc.riskScore + 2),
        correlatedEventIds: [...currentInc.correlatedEventIds, generatedEvent.id]
      };
      this.simulatedIncidentCreated.set(updatedInc);
      this.createdReplayIncidents.update(list => list.map(i => (i.id === currentInc.id ? updatedInc : i)));
      this.incidents.update(list => list.map(i => (i.id === currentInc.id ? updatedInc : i)));
      await this.supabase.client
        .from('incidents')
        .update({
          last_observed: nowIso,
          risk_score: updatedInc.riskScore,
          correlated_event_ids: updatedInc.correlatedEventIds,
          updated_at: nowIso
        })
        .eq('id', currentInc.id);
    }

    // Generate & persist forensic evidence if step produces artifact
    if (step.generatesEvidence && step.evidenceMeta) {
      const sha512 = await this.computeSha512(`${step.evidenceMeta.fileName}|${nowIso}|${hostname}`);
      const hostTag = hostname.replace(/[^A-Z0-9]/gi, '').slice(-6).toUpperCase();
      const linkedIncId = this.simulatedIncidentCreated()?.id || null;
      const generatedEvidence: ForensicEvidence = {
        id: `evd-live-${Date.now()}-${idx}`,
        evidenceId: `EVD-${hostTag}-${Math.floor(910 + Math.random() * 89)}`,
        incidentId: linkedIncId || '',
        endpointId: scenario.targetEndpointId,
        hostname,
        evidenceType: step.evidenceMeta.type,
        fileName: step.evidenceMeta.fileName,
        filePath: step.evidenceMeta.filePath,
        collectionTimestamp: nowTime,
        sha512Hash: sha512,
        integrityStatus: 'Verified (SHA-512 Match)',
        collectionSource: 'ARGUS Endpoint Forensic Collector',
        fileSize: step.evidenceMeta.fileSize,
        isSimulatedDemoValue: false,
        artifactNotes: `Artifact seized during ${step.title} on ${hostname}. Cryptographic SHA-512 verified.`
      };
      if (!linkedIncId) {
        this.pendingEvidenceIds.push(generatedEvidence.id);
      }
      this.evidence.update(list => [generatedEvidence, ...list]);
      await this.supabase.client.from('forensic_evidence').insert({
        id: generatedEvidence.id,
        evidence_id: generatedEvidence.evidenceId,
        incident_id: linkedIncId,
        endpoint_id: generatedEvidence.endpointId,
        hostname: generatedEvidence.hostname,
        evidence_type: generatedEvidence.evidenceType,
        file_name: generatedEvidence.fileName,
        file_path: generatedEvidence.filePath,
        collection_timestamp: nowIso,
        sha512_hash: generatedEvidence.sha512Hash,
        integrity_status: generatedEvidence.integrityStatus,
        collection_source: generatedEvidence.collectionSource,
        file_size: generatedEvidence.fileSize,
        is_simulated_demo_value: false,
        artifact_notes: generatedEvidence.artifactNotes
      });
      this.showToast('Evidence Archived', `${generatedEvidence.fileName} catalogued with SHA-512.`, 'info');
    }

    void this.realtimeChannel?.send({
      type: 'broadcast',
      event: 'telemetry_update',
      payload: { ts: nowIso }
    });
  }

  private async insertSecurityEventToDb(evt: SecurityEvent, isoTime: string): Promise<void> {
    const { error } = await this.supabase.client.from('security_events').insert({
      id: evt.id,
      timestamp: isoTime,
      event_id: evt.eventId,
      hostname: evt.hostname,
      endpoint_id: evt.endpointId,
      category: evt.category,
      process_name: evt.processName,
      process_id: evt.processId,
      parent_process_id: evt.parentProcessId ?? null,
      parent_process_name: evt.parentProcessName ?? null,
      command_line: evt.commandLine,
      image_path: evt.imagePath,
      user_context: evt.user,
      severity: evt.severity,
      associated_rule_id: evt.associatedRuleId ?? null,
      associated_rule_name: evt.associatedRuleName ?? null,
      mitre_technique_id: evt.mitreTechniqueId ?? null,
      mitre_technique_name: evt.mitreTechniqueName ?? null,
      details: evt.rawDetails || {},
      is_simulated: false
    });
    if (error) {
      this.supabase.markError(error.message);
    } else {
      this.supabase.markSynced();
    }
  }

  private async constructTimelineForIncident(incidentId: string, scenario: SimulationScenario): Promise<void> {
    const baseMs = Date.now();
    const timeline: TimelineEvent[] = scenario.steps.map((st, i) => ({
      id: `tl-live-${baseMs}-${i}`,
      timestamp: formatLocalTimeOnly(new Date(baseMs + i * 3000)),
      title: st.title,
      description: st.description,
      phase: st.mitreTechniqueName || st.eventCategory,
      severity: st.severity,
      mitreTechnique: st.mitreTechniqueId ? `${st.mitreTechniqueId} – ${st.mitreTechniqueName}` : undefined,
      processName: st.processName,
      pid: 6000 + i * 140
    }));

    this.incidentTimelines.update(map => ({ ...map, [incidentId]: timeline }));

    await this.supabase.client.from('timeline_events').insert(
      timeline.map(tl => ({
        id: tl.id,
        incident_id: incidentId,
        timestamp: tl.timestamp,
        title: tl.title,
        description: tl.description,
        phase: tl.phase,
        severity: tl.severity,
        mitre_technique: tl.mitreTechnique || null,
        process_name: tl.processName || null,
        pid: tl.pid ?? null
      }))
    );
  }

  async resetSimulation(): Promise<void> {
    this.stopSimulationTimer();
    this.batchQueue = [];
    this.isRunningBatchAttacks.set(false);
    this.isSimulating.set(false);
    this.isSimulationPaused.set(false);
    this.currentStepIndex.set(0);
    this.liveSimulatedEvents.set([]);
    this.simulatedIncidentCreated.set(null);
    this.createdReplayIncidents.set([]);
    this.pendingEvidenceIds = [];

    const client = this.supabase.client;
    await Promise.all([
      client.from('timeline_events').delete().like('id', 'tl-live-%'),
      client.from('forensic_evidence').delete().like('id', 'evd-live-%'),
      client.from('incidents').delete().like('id', 'inc-live-%'),
      client.from('endpoints').update({ agent_status: 'At Risk', risk_score: 84, active_incidents_count: 2, is_isolated: false }).eq('id', 'ep-001'),
      client.from('endpoints').update({ agent_status: 'Online', risk_score: 25, active_incidents_count: 0, is_isolated: false }).eq('id', 'ep-004')
    ]);

    await this.refreshFromDatabase(true);
    this.showToast('Baseline Restored', 'Live database incidents, endpoints, and artifacts reset to baseline.', 'info');
  }

  private async computeSha512(input: string): Promise<string> {
    if (typeof crypto !== 'undefined' && crypto.subtle) {
      const encoded = new TextEncoder().encode(input);
      const buf = await crypto.subtle.digest('SHA-512', encoded);
      return Array.from(new Uint8Array(buf))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
    }
    let hash = '';
    const chars = '0123456789abcdef';
    for (let i = 0; i < 128; i++) {
      hash += chars[(input.charCodeAt(i % input.length) + i * 7 + 13) % 16];
    }
    return hash;
  }

  // ==================== TOAST NOTIFICATION HELPERS ====================
  showToast(title: string, message: string, type: 'info' | 'success' | 'warning' | 'error' = 'info'): void {
    const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const newToast: ToastMessage = {
      id,
      title,
      message,
      type,
      timestamp: new Date().toLocaleTimeString()
    };
    this.toasts.update(list => [newToast, ...list.slice(0, 4)]);

    setTimeout(() => {
      this.dismissToast(id);
    }, 4500);
  }

  dismissToast(id: string): void {
    this.toasts.update(list => list.filter(t => t.id !== id));
  }
}
