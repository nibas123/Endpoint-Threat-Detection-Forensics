import { Injectable, signal, computed } from '@angular/core';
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
  SeverityLevel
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
export class SecurityStateService {
  // Primary State Signals
  readonly endpoints = signal<Endpoint[]>(JSON.parse(JSON.stringify(INITIAL_ENDPOINTS)));
  readonly rules = signal<SigmaRule[]>(JSON.parse(JSON.stringify(INITIAL_RULES)));
  readonly events = signal<SecurityEvent[]>(JSON.parse(JSON.stringify(INITIAL_EVENTS)));
  readonly incidents = signal<SecurityIncident[]>(JSON.parse(JSON.stringify(INITIAL_INCIDENTS)));
  readonly evidence = signal<ForensicEvidence[]>(JSON.parse(JSON.stringify(INITIAL_EVIDENCE)));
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

  // UI & Toast Notifications
  readonly toasts = signal<ToastMessage[]>([]);
  readonly globalSearchTerm = signal<string>('');

  // Simulation State Signals
  readonly isSimulating = signal<boolean>(false);
  readonly isSimulationPaused = signal<boolean>(false);
  readonly activeScenarioId = signal<string>('scen-1');
  readonly currentStepIndex = signal<number>(0);
  readonly simulationSpeed = signal<'Slow' | 'Normal' | 'Fast'>('Normal');
  readonly liveSimulatedEvents = signal<SecurityEvent[]>([]);
  readonly simulatedIncidentCreated = signal<SecurityIncident | null>(null);

  // Interval reference for live progressive simulation
  private simulationTimer: any = null;

  // Computed Metrics
  readonly totalEndpoints = computed(() => this.endpoints().length);
  readonly onlineEndpoints = computed(() => this.endpoints().filter(e => e.agentStatus === 'Online').length);
  readonly atRiskEndpoints = computed(() => this.endpoints().filter(e => e.agentStatus === 'At Risk' || e.agentStatus === 'Under Investigation').length);
  readonly activeThreatsCount = computed(() => 
    this.incidents().filter(i => (i.severity === 'Critical' || i.severity === 'High') && i.status !== 'Resolved' && i.status !== 'False Positive').length
  );
  readonly criticalIncidentsCount = computed(() => 
    this.incidents().filter(i => i.severity === 'Critical' && i.status !== 'Resolved' && i.status !== 'False Positive').length
  );
  readonly eventsCollectedToday = computed(() => 18452 + (this.events().length - INITIAL_EVENTS.length));
  readonly activeRulesCount = computed(() => this.rules().filter(r => r.status === 'Active').length);

  constructor() {}

  // ==================== ENDPOINT METHODS ====================
  getEndpointById(id: string): Endpoint | undefined {
    return this.endpoints().find(e => e.id === id);
  }

  updateEndpoint(updated: Endpoint): void {
    this.endpoints.update(list => list.map(e => e.id === updated.id ? updated : e));
  }

  // ==================== RULE METHODS ====================
  getRuleById(id: string): SigmaRule | undefined {
    return this.rules().find(r => r.id === id || r.ruleId === id);
  }

  toggleRuleStatus(id: string): void {
    this.rules.update(list => list.map(r => {
      if (r.id === id || r.ruleId === id) {
        const nextStatus = r.status === 'Active' ? 'Disabled' : 'Active';
        return { ...r, status: nextStatus };
      }
      return r;
    }));
    this.showToast('Rule Status Updated', `Detection rule status toggled.`, 'info');
  }

  // ==================== INCIDENT METHODS ====================
  getIncidentById(id: string): SecurityIncident | undefined {
    return this.incidents().find(i => i.id === id || i.incidentNumber === id);
  }

  updateIncidentStatus(id: string, status: IncidentStatus): void {
    this.incidents.update(list => list.map(i => {
      if (i.id === id || i.incidentNumber === id) {
        return { ...i, status };
      }
      return i;
    }));
    this.showToast('Incident Status Updated', `Incident ${id} status set to ${status}.`, 'success');
  }

  addIncidentNote(incidentId: string, author: string, content: string): void {
    const newNote = {
      id: `note-${Date.now()}`,
      author,
      timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19) + ' UTC',
      content
    };
    this.incidents.update(list => list.map(i => {
      if (i.id === incidentId || i.incidentNumber === incidentId) {
        return { ...i, notes: [newNote, ...i.notes] };
      }
      return i;
    }));
    this.showToast('Investigation Note Added', 'Your finding has been appended to the incident record.', 'info');
  }

  // ==================== EVIDENCE METHODS ====================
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

  verifyEvidenceIntegrity(evidenceId: string): void {
    this.evidence.update(list => list.map(e => {
      if (e.id === evidenceId || e.evidenceId === evidenceId) {
        return { ...e, integrityStatus: 'Verified (SHA-512 Match)' };
      }
      return e;
    }));
    this.showToast('Cryptographic Verification', `SHA-512 integrity re-calculated and verified.`, 'success');
  }

  // ==================== TIMELINE & PROCESS TREE ====================
  getTimelineForIncident(incidentId: string): TimelineEvent[] {
    const timelines = this.incidentTimelines();
    if (timelines[incidentId]) {
      return timelines[incidentId];
    }
    // Fallback: construct from events if possible
    const inc = this.getIncidentById(incidentId);
    if (!inc) return [];
    return this.events()
      .filter(e => inc.correlatedEventIds.includes(e.id))
      .map(e => ({
        id: `tl-${e.id}`,
        timestamp: e.timestamp.split(' ')[1] || e.timestamp,
        title: e.associatedRuleName || e.processName,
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
      return trees[incidentId];
    }
    // Return default tree structure for demonstration
    return INITIAL_PROCESS_TREE_INC001;
  }

  // ==================== SIMULATION ENGINE ====================
  getActiveScenario(): SimulationScenario | undefined {
    return this.scenarios().find(s => s.id === this.activeScenarioId());
  }

  selectScenario(scenarioId: string): void {
    if (this.isSimulating()) {
      this.stopSimulationTimer();
    }
    this.activeScenarioId.set(scenarioId);
    this.currentStepIndex.set(0);
    this.liveSimulatedEvents.set([]);
    this.isSimulating.set(false);
    this.isSimulationPaused.set(false);
    this.simulatedIncidentCreated.set(null);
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
      'Simulation Started', 
      `Executing scenario: ${scenario.name} on ${scenario.targetHostname}`, 
      'info'
    );

    this.runSimulationStepTimer();
  }

  pauseSimulation(): void {
    this.isSimulationPaused.set(true);
    this.stopSimulationTimer();
    this.showToast('Simulation Paused', 'Event stream paused. You can resume or step manually.', 'warning');
  }

  resumeSimulation(): void {
    this.isSimulationPaused.set(false);
    this.showToast('Simulation Resumed', 'Continuing progressive attack execution.', 'info');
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
      this.executeNextSimulationStep();
    } else {
      this.showToast('Simulation Completed', 'All attack scenario events have been generated and correlated.', 'success');
    }
  }

  private runSimulationStepTimer(): void {
    const delayMap = { 'Slow': 3500, 'Normal': 1800, 'Fast': 800 };
    const delay = delayMap[this.simulationSpeed()];

    // Execute first step immediately if at index 0
    if (this.currentStepIndex() === 0) {
      this.executeNextSimulationStep();
    }

    this.simulationTimer = setInterval(() => {
      const scenario = this.getActiveScenario();
      if (!scenario || this.currentStepIndex() >= scenario.steps.length) {
        this.stopSimulationTimer();
        this.isSimulating.set(false);
        this.showToast('Simulation Complete', `Threat correlation and evidence collection finalized.`, 'success');
        return;
      }
      this.executeNextSimulationStep();
    }, delay);
  }

  private stopSimulationTimer(): void {
    if (this.simulationTimer) {
      clearInterval(this.simulationTimer);
      this.simulationTimer = null;
    }
  }

  private executeNextSimulationStep(): void {
    const scenario = this.getActiveScenario();
    if (!scenario) return;

    const idx = this.currentStepIndex();
    if (idx >= scenario.steps.length) return;

    const step = scenario.steps[idx];
    const targetEndpoint = this.getEndpointById(scenario.targetEndpointId);
    const hostname = targetEndpoint ? targetEndpoint.hostname : scenario.targetHostname;
    const nowTime = new Date().toISOString().replace('T', ' ').substring(0, 19) + ' UTC';

    // 1. Generate Security Event
    const rule = step.triggerRuleId ? this.getRuleById(step.triggerRuleId) : undefined;
    const generatedEvent: SecurityEvent = {
      id: `sim-evt-${Date.now()}-${idx}`,
      timestamp: nowTime,
      eventId: step.eventCategory === 'Network Connection' ? 3 : (step.eventCategory === 'File Creation' ? 11 : (step.eventCategory === 'Registry Modification' ? 13 : 1)),
      category: step.eventCategory,
      hostname,
      endpointId: scenario.targetEndpointId,
      processName: step.processName,
      processId: 6000 + (idx * 140),
      parentProcessName: idx > 0 ? scenario.steps[idx - 1].processName : 'explorer.exe',
      parentProcessId: 4000,
      commandLine: step.commandLine,
      imagePath: `C:\\Windows\\System32\\${step.processName}`,
      user: targetEndpoint?.loggedInUser || 'corp\\user',
      severity: step.severity,
      associatedRuleId: rule?.ruleId || step.triggerRuleId,
      associatedRuleName: rule?.title,
      mitreTechniqueId: step.mitreTechniqueId,
      mitreTechniqueName: step.mitreTechniqueName,
      isSimulated: true
    };

    // 2. Increment Rule trigger count if rule matched
    if (step.triggerRuleId) {
      this.rules.update(list => list.map(r => {
        if (r.id === step.triggerRuleId || r.ruleId === step.triggerRuleId) {
          return { ...r, triggerCount: r.triggerCount + 1 };
        }
        return r;
      }));
    }

    // 3. Prepend into Live Simulation Stream and Global Events
    this.liveSimulatedEvents.update(list => [generatedEvent, ...list]);
    this.events.update(list => [generatedEvent, ...list]);

    // 4. Update Target Endpoint Risk & Status
    this.endpoints.update(list => list.map(ep => {
      if (ep.id === scenario.targetEndpointId) {
        const newScore = Math.min(100, Math.max(ep.riskScore, 75 + (idx * 5)));
        return {
          ...ep,
          riskScore: newScore,
          agentStatus: newScore > 80 ? 'At Risk' : ep.agentStatus,
          activeIncidentsCount: ep.activeIncidentsCount + (idx === 2 ? 1 : 0)
        };
      }
      return ep;
    }));

    // 5. Generate Evidence if specified
    if (step.generatesEvidence && step.evidenceMeta) {
      const generatedEvidence: ForensicEvidence = {
        id: `evd-sim-${Date.now()}`,
        evidenceId: `EVD-SIM-${100 + idx}`,
        incidentId: this.simulatedIncidentCreated()?.id || 'inc-sim-active',
        endpointId: scenario.targetEndpointId,
        hostname,
        evidenceType: step.evidenceMeta.type,
        fileName: step.evidenceMeta.fileName,
        filePath: step.evidenceMeta.filePath,
        collectionTimestamp: nowTime,
        sha512Hash: this.generateDemoHash(step.evidenceMeta.fileName),
        integrityStatus: 'Verified (SHA-512 Match)',
        collectionSource: 'ARGUS Simulation Forensic Engine',
        fileSize: step.evidenceMeta.fileSize,
        isSimulatedDemoValue: true,
        artifactNotes: `Forensic artifact captured during simulated attack sequence: ${step.title}. Demonstration hash value calculated.`
      };
      this.evidence.update(list => [generatedEvidence, ...list]);
      this.showToast('Evidence Collected', `Forensic artifact ${generatedEvidence.fileName} catalogued with SHA-512.`, 'info');
    }

    // 6. Correlate Events and Form Simulated Incident when threshold reached
    if (idx >= 2 && !this.simulatedIncidentCreated()) {
      const incId = `inc-sim-${Date.now().toString().slice(-4)}`;
      const simIncident: SecurityIncident = {
        id: incId,
        incidentNumber: `INC-2026-SIM${idx}`,
        title: `Correlated Threat: ${scenario.name}`,
        description: `Simulated attack scenario detected. Sigma detection rules and process telemetry correlated across ${idx + 1} events.`,
        endpointId: scenario.targetEndpointId,
        hostname,
        severity: scenario.expectedSeverity,
        riskScore: 88,
        status: 'New',
        firstObserved: this.liveSimulatedEvents()[this.liveSimulatedEvents().length - 1]?.timestamp || nowTime,
        lastObserved: nowTime,
        correlatedEventIds: this.liveSimulatedEvents().map(e => e.id),
        correlatedRuleIds: scenario.expectedSigmaRules,
        mitreTechniques: [
          { id: scenario.mitreTechnique.split(' ')[0], name: scenario.mitreTechnique, tactic: scenario.mitreTactic }
        ],
        rootCauseHypothesis: `Simulated intrusion via ${scenario.name}`,
        analystAssigned: 'Aarya (Lead Forensic Investigator)',
        correlationReason: `Rule-based multi-event correlation engine grouped ${idx + 1} events sharing endpoint ${hostname} and attack chain lineage.`,
        notes: [
          {
            id: `note-sim-1`,
            author: 'ARGUS Automated Correlation Engine',
            timestamp: nowTime,
            content: `Sigma rules matched: ${scenario.expectedSigmaRules.join(', ')}. Incident prioritized for forensic timeline reconstruction.`
          }
        ],
        isSimulated: true
      };

      this.simulatedIncidentCreated.set(simIncident);
      this.incidents.update(list => [simIncident, ...list]);

      // Construct and register timeline for this newly correlated incident
      this.constructTimelineForSimulatedIncident(incId, scenario);

      this.showToast(
        'Security Incident Correlated!', 
        `New incident ${simIncident.incidentNumber} created from correlated events.`, 
        'warning'
      );
    } else if (this.simulatedIncidentCreated()) {
      // Append new event ID to correlated events of the incident
      const currentInc = this.simulatedIncidentCreated()!;
      const updatedInc: SecurityIncident = {
        ...currentInc,
        lastObserved: nowTime,
        riskScore: Math.min(98, currentInc.riskScore + 3),
        correlatedEventIds: [...currentInc.correlatedEventIds, generatedEvent.id]
      };
      this.simulatedIncidentCreated.set(updatedInc);
      this.incidents.update(list => list.map(i => i.id === currentInc.id ? updatedInc : i));
    }

    // Advance step
    this.currentStepIndex.set(idx + 1);
  }

  private constructTimelineForSimulatedIncident(incidentId: string, scenario: SimulationScenario): void {
    const timeline: TimelineEvent[] = scenario.steps.map((st, i) => ({
      id: `tl-sim-${i}`,
      timestamp: `10:31:${(10 + (i * 3)).toString().padStart(2, '0')} UTC`,
      title: st.title,
      description: st.description,
      phase: st.mitreTechniqueName || st.eventCategory,
      severity: st.severity,
      mitreTechnique: st.mitreTechniqueId ? `${st.mitreTechniqueId} – ${st.mitreTechniqueName}` : undefined,
      processName: st.processName,
      pid: 6000 + (i * 140)
    }));

    this.incidentTimelines.update(map => ({
      ...map,
      [incidentId]: timeline
    }));

    // Dynamic Process Tree for the simulated incident
    const rootNode: ProcessNode = {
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
          processName: scenario.steps[0]?.processName || 'cmd.exe',
          imagePath: `C:\\Windows\\System32\\${scenario.steps[0]?.processName}`,
          commandLine: scenario.steps[0]?.commandLine || 'cmd.exe',
          startTime: '10:31:00 UTC',
          isSuspicious: true,
          threatLevel: scenario.steps[0]?.severity || 'Low',
          associatedEventIds: [],
          children: scenario.steps.slice(1).map((st, si) => ({
            processId: 6000 + (si * 140),
            parentProcessId: 4812,
            processName: st.processName,
            imagePath: `C:\\Windows\\System32\\${st.processName}`,
            commandLine: st.commandLine,
            startTime: `10:31:${(10 + (si * 3)).toString().padStart(2, '0')} UTC`,
            isSuspicious: st.severity === 'Critical' || st.severity === 'High',
            threatLevel: st.severity,
            associatedEventIds: [],
            children: []
          }))
        }
      ]
    };

    this.incidentProcessTrees.update(map => ({
      ...map,
      [incidentId]: rootNode
    }));
  }

  resetSimulation(): void {
    this.stopSimulationTimer();
    this.isSimulating.set(false);
    this.isSimulationPaused.set(false);
    this.currentStepIndex.set(0);
    this.liveSimulatedEvents.set([]);
    this.simulatedIncidentCreated.set(null);

    // Deep restore of baseline data
    this.endpoints.set(JSON.parse(JSON.stringify(INITIAL_ENDPOINTS)));
    this.rules.set(JSON.parse(JSON.stringify(INITIAL_RULES)));
    this.events.set(JSON.parse(JSON.stringify(INITIAL_EVENTS)));
    this.incidents.set(JSON.parse(JSON.stringify(INITIAL_INCIDENTS)));
    this.evidence.set(JSON.parse(JSON.stringify(INITIAL_EVIDENCE)));
    this.incidentTimelines.set({
      'inc-001': JSON.parse(JSON.stringify(INITIAL_TIMELINE_INC001)),
      'inc-002': JSON.parse(JSON.stringify(INITIAL_TIMELINE_INC002)),
      'inc-003': JSON.parse(JSON.stringify(INITIAL_TIMELINE_INC003))
    });
    this.incidentProcessTrees.set({
      'inc-001': JSON.parse(JSON.stringify(INITIAL_PROCESS_TREE_INC001)),
      'inc-002': JSON.parse(JSON.stringify(INITIAL_PROCESS_TREE_INC002)),
      'inc-003': JSON.parse(JSON.stringify(INITIAL_PROCESS_TREE_INC003))
    });

    this.showToast('Environment Reset', 'Baseline telemetry, rule triggers, and incidents successfully restored.', 'info');
  }

  private generateDemoHash(seed: string): string {
    // Generates realistic-looking 128-char SHA-512 demonstration hash
    let hash = '';
    const chars = '0123456789abcdef';
    for (let i = 0; i < 128; i++) {
      const idx = (seed.charCodeAt(i % seed.length) + (i * 7) + 13) % 16;
      hash += chars[idx];
    }
    return hash;
  }

  // ==================== TOAST NOTIFICATION HELPERS ====================
  showToast(title: string, message: string, type: 'info' | 'success' | 'warning' | 'error' = 'info'): void {
    const id = `toast-${Date.now()}-${Math.random().toString(36).substr(2, 4)}`;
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


