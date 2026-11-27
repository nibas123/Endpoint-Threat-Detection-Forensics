import { Component, inject, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, RouterModule } from '@angular/router';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { SecurityIncident, TimelineEvent, ForensicEvidence, SecurityEvent } from '../../core/models/security.models';

@Component({
  selector: 'app-reports',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule, IconComponent],
  template: `
    <div class="space-y-6">
      <!-- Header (Hidden on Print) -->
      <div class="no-print flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#1a2538] pb-4">
        <div>
          <h1 class="text-xl font-bold text-slate-100 tracking-tight flex items-center gap-2.5">
            <app-icon name="bar-chart-2" [size]="22" classNames="text-sky-400"></app-icon>
            Digital Forensics &amp; Threat Reports
          </h1>
          <p class="text-xs text-slate-400 mt-1">
            Automated forensic dossier generation, MITRE ATT&amp;CK mappings, and academic presentation exports.
          </p>
        </div>

        <div class="flex items-center gap-2.5">
          <button 
            (click)="printReport()"
            class="px-3.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold flex items-center gap-2 shadow-sm transition-colors">
            <app-icon name="printer" [size]="14"></app-icon>
            <span>Print / Save as PDF</span>
          </button>
          <button 
            (click)="exportReportJson()"
            class="px-3 py-1.5 rounded-lg bg-[#0e1626] hover:bg-[#152238] border border-[#1e2d47] text-slate-200 text-xs font-medium flex items-center gap-2 transition-colors">
            <app-icon name="download" [size]="14"></app-icon>
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      <!-- Report Generator Controls (Hidden on Print) -->
      <div class="no-print p-4 rounded-xl bg-[#0c1322] border border-[#1b263b] flex flex-wrap items-center justify-between gap-4">
        <div class="flex flex-wrap items-center gap-3 text-xs">
          <div class="flex items-center gap-1.5 bg-[#070b14] px-3 py-1.5 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400 font-semibold">Report Template:</span>
            <select 
              [(ngModel)]="selectedTemplate"
              class="bg-transparent text-slate-200 focus:outline-none cursor-pointer font-medium">
              <option value="investigation">Comprehensive Incident Investigation Report</option>
              <option value="endpoint">Fleet Endpoint Security Health Summary</option>
              <option value="detection">Sigma Detection Performance &amp; Rule Hits</option>
            </select>
          </div>

          <div *ngIf="selectedTemplate === 'investigation'" class="flex items-center gap-1.5 bg-[#070b14] px-3 py-1.5 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400 font-semibold">Target Case:</span>
            <select 
              [ngModel]="selectedIncidentId"
              (ngModelChange)="onIncidentSelect($event)"
              class="bg-transparent text-sky-400 focus:outline-none cursor-pointer font-mono font-bold">
              <option *ngFor="let inc of state.incidents()" [value]="inc.id">
                {{ inc.incidentNumber }} – {{ inc.title }}
              </option>
            </select>
          </div>
        </div>

        <div class="text-[11px] text-slate-400 font-mono">
          Generated: {{ currentDate }} &bull; Author: Aarya (Lead Investigator)
        </div>
      </div>

      <!-- Printable Document Container -->
      <div class="printable-card p-8 rounded-2xl bg-[#0c1322] border border-[#1b263b] shadow-2xl text-slate-200 space-y-8 font-sans max-w-5xl mx-auto">
        <!-- Document Formal Header -->
        <div class="border-b-2 border-sky-500/80 pb-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <div class="flex items-center gap-2">
              <span class="font-mono text-xl font-bold tracking-widest text-slate-100">ARGUS</span>
              <span class="text-xs uppercase font-semibold px-2 py-0.5 rounded bg-sky-500/20 text-sky-300 border border-sky-500/40">
                Official Forensic Dossier
              </span>
            </div>
            <p class="text-xs text-slate-400 mt-1 font-mono">
              Unified Rule-Based Framework for Endpoint Threat Detection, Event Correlation, and Forensic Reconstruction
            </p>
          </div>

          <div class="text-right font-mono text-xs text-slate-400">
            <div>Case Ref: <strong class="text-sky-300">{{ selectedIncident?.incidentNumber }}</strong></div>
            <div>Classification: <strong class="text-red-400">CONFIDENTIAL / INCIDENT RESPONSE</strong></div>
            <div>Timestamp: {{ currentDate }}</div>
          </div>
        </div>

        <!-- 1. Incident Overview Section -->
        <div class="space-y-3">
          <h2 class="text-sm font-bold uppercase tracking-wider text-sky-400 border-b border-slate-800 pb-1 flex items-center gap-2">
            <span>1. Incident &amp; Threat Intelligence Summary</span>
          </h2>

          <div class="grid grid-cols-2 sm:grid-cols-4 gap-4 p-4 rounded-xl bg-[#070b14] border border-slate-800 font-mono text-xs">
            <div>
              <span class="text-slate-400 text-[10px] block font-sans">Incident Number</span>
              <strong class="text-sky-300 font-bold">{{ selectedIncident?.incidentNumber }}</strong>
            </div>
            <div>
              <span class="text-slate-400 text-[10px] block font-sans">Calculated Risk Score</span>
              <strong class="text-red-400 font-bold">{{ selectedIncident?.riskScore }}/100 (Critical)</strong>
            </div>
            <div>
              <span class="text-slate-400 text-[10px] block font-sans">Investigation Status</span>
              <strong class="text-emerald-400 font-bold">{{ selectedIncident?.status }}</strong>
            </div>
            <div>
              <span class="text-slate-400 text-[10px] block font-sans">Lead Case Investigator</span>
              <strong class="text-slate-200">{{ selectedIncident?.analystAssigned }}</strong>
            </div>
          </div>

          <div class="text-xs text-slate-300 leading-relaxed mt-2">
            <strong>Incident Description:</strong> {{ selectedIncident?.description }}
          </div>

          <div class="text-xs text-slate-300 leading-relaxed bg-[#070b14] p-3 rounded-lg border border-slate-800">
            <strong class="text-sky-300">Root Cause Hypothesis:</strong> {{ selectedIncident?.rootCauseHypothesis }}
          </div>
        </div>

        <!-- 2. Affected Endpoint Details -->
        <div class="space-y-3">
          <h2 class="text-sm font-bold uppercase tracking-wider text-sky-400 border-b border-slate-800 pb-1 flex items-center gap-2">
            <span>2. Affected Host Telemetry Profile</span>
          </h2>

          <div class="grid grid-cols-3 gap-3 p-3 rounded-xl bg-[#070b14] border border-slate-800 text-xs font-mono">
            <div>
              <span class="text-slate-400 text-[10px] font-sans block">Hostname</span>
              <span class="text-slate-100 font-bold">{{ targetEndpoint?.hostname }}</span>
            </div>
            <div>
              <span class="text-slate-400 text-[10px] font-sans block">Assigned IPv4 Address</span>
              <span class="text-slate-100">{{ targetEndpoint?.ipAddress }}</span>
            </div>
            <div>
              <span class="text-slate-400 text-[10px] font-sans block">Operating System</span>
              <span class="text-slate-100">{{ targetEndpoint?.os }}</span>
            </div>
            <div>
              <span class="text-slate-400 text-[10px] font-sans block">Authenticated User</span>
              <span class="text-slate-100">{{ targetEndpoint?.loggedInUser }}</span>
            </div>
            <div>
              <span class="text-slate-400 text-[10px] font-sans block">Sensor / Sysmon Version</span>
              <span class="text-slate-100">{{ targetEndpoint?.systemInfo?.sysmonVersion }}</span>
            </div>
            <div>
              <span class="text-slate-400 text-[10px] font-sans block">Host Agent Status</span>
              <span class="text-red-400 font-bold">{{ targetEndpoint?.agentStatus }}</span>
            </div>
          </div>
        </div>

        <!-- 3. Triggered Sigma Rules & Detection Logic -->
        <div class="space-y-3">
          <h2 class="text-sm font-bold uppercase tracking-wider text-sky-400 border-b border-slate-800 pb-1 flex items-center gap-2">
            <span>3. Triggered Sigma Detection Signatures</span>
          </h2>

          <div class="space-y-2">
            <div 
              *ngFor="let ruleId of selectedIncident?.correlatedRuleIds"
              class="p-3 rounded-lg bg-[#070b14] border border-slate-800 text-xs">
              <div class="flex items-center justify-between font-mono text-[11px] mb-1">
                <span class="font-bold text-sky-400">{{ ruleId }} &bull; {{ getRuleTitle(ruleId) }}</span>
                <span class="text-amber-400 font-semibold">{{ getRuleSeverity(ruleId) }}</span>
              </div>
              <p class="text-slate-400 text-[11px]">{{ getRuleDescription(ruleId) }}</p>
            </div>
          </div>
        </div>

        <!-- 4. MITRE ATT&CK Matrix -->
        <div class="space-y-3">
          <h2 class="text-sm font-bold uppercase tracking-wider text-sky-400 border-b border-slate-800 pb-1 flex items-center gap-2">
            <span>4. MITRE ATT&amp;CK Adversary Mapping</span>
          </h2>

          <div class="grid grid-cols-2 sm:grid-cols-3 gap-3">
            <div 
              *ngFor="let t of selectedIncident?.mitreTechniques" 
              class="p-3 rounded-lg bg-[#070b14] border border-slate-800 text-xs">
              <div class="font-mono text-sky-400 font-bold text-[11px]">{{ t.id }}</div>
              <div class="font-semibold text-slate-200 mt-0.5">{{ t.name }}</div>
              <div class="text-[10px] text-slate-400 mt-1 uppercase font-mono">{{ t.tactic }}</div>
            </div>
          </div>
        </div>

        <!-- 5. Forensic Attack Timeline Table -->
        <div class="space-y-3">
          <h2 class="text-sm font-bold uppercase tracking-wider text-sky-400 border-b border-slate-800 pb-1 flex items-center gap-2">
            <span>5. Forensic Timeline Reconstruction</span>
          </h2>

          <div class="rounded-xl border border-slate-800 overflow-hidden">
            <table class="w-full text-left text-xs font-mono">
              <thead class="bg-[#070b14] border-b border-slate-800 text-slate-400 text-[10px] uppercase font-sans">
                <tr>
                  <th class="py-2 px-3">Time</th>
                  <th class="py-2 px-3">Attack Stage</th>
                  <th class="py-2 px-3">PID</th>
                  <th class="py-2 px-3">Observed Process Activity</th>
                  <th class="py-2 px-3 text-right">Severity</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-slate-800/60">
                <tr *ngFor="let t of timeline" class="hover:bg-slate-800/20">
                  <td class="py-2.5 px-3 text-sky-300 font-bold">{{ t.timestamp }}</td>
                  <td class="py-2.5 px-3 font-sans text-slate-300 font-medium">{{ t.title }}</td>
                  <td class="py-2.5 px-3 text-slate-400">{{ t.pid || 'N/A' }}</td>
                  <td class="py-2.5 px-3 text-slate-300 truncate max-w-sm">{{ t.description }}</td>
                  <td class="py-2.5 px-3 text-right font-sans">
                    <span 
                      class="px-2 py-0.5 rounded text-[10px] font-bold"
                      [ngClass]="t.severity === 'Critical' ? 'bg-red-500/20 text-red-300' : 'bg-slate-800 text-slate-300'">
                      {{ t.severity }}
                    </span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <!-- 6. Forensic Evidence Inventory -->
        <div class="space-y-3">
          <h2 class="text-sm font-bold uppercase tracking-wider text-sky-400 border-b border-slate-800 pb-1 flex items-center gap-2">
            <span>6. Seized Forensic Artifacts &amp; Cryptographic Integrity</span>
          </h2>

          <div class="space-y-2">
            <div 
              *ngFor="let ev of evidenceList" 
              class="p-3 rounded-lg bg-[#070b14] border border-slate-800 text-xs font-mono">
              <div class="flex items-center justify-between text-[11px] mb-1">
                <span class="font-bold text-sky-300">{{ ev.evidenceId }} – {{ ev.fileName }} ({{ ev.evidenceType }})</span>
                <span class="text-emerald-400 font-semibold">{{ ev.integrityStatus }}</span>
              </div>
              <div class="text-slate-400 text-[10px]">Path: {{ ev.filePath }} &bull; Size: {{ ev.fileSize }}</div>
              <div class="text-sky-300 text-[10px] break-all select-all mt-1">SHA-256: {{ ev.sha256Hash }}</div>
            </div>
          </div>
        </div>

        <!-- 7. Conclusion & Sign-off -->
        <div class="pt-6 border-t border-slate-800 grid grid-cols-2 gap-8 text-xs font-mono">
          <div>
            <div class="text-slate-400">Forensic Investigation Lead:</div>
            <div class="text-slate-100 font-bold mt-1">Aarya, Lead Forensic Investigator</div>
            <div class="text-slate-400 text-[10px]">Department of Computer Science &amp; Security</div>
          </div>
          <div class="text-right">
            <div class="text-slate-400">Platform Verification:</div>
            <div class="text-emerald-400 font-bold mt-1">ARGUS EDR Engine v2.4.1</div>
            <div class="text-slate-400 text-[10px]">Academic Demonstration Signature</div>
          </div>
        </div>
      </div>
    </div>
  `
})
export class ReportsComponent implements OnInit {
  route = inject(ActivatedRoute);
  state = inject(SecurityStateService);

  selectedTemplate = 'investigation';
  selectedIncidentId = 'inc-001';
  currentDate = new Date().toUTCString().slice(0, 22) + ' UTC';

  selectedIncident: SecurityIncident | undefined;
  targetEndpoint: any;
  timeline: TimelineEvent[] = [];
  evidenceList: ForensicEvidence[] = [];

  ngOnInit(): void {
    this.route.queryParams.subscribe(params => {
      if (params['incident']) {
        this.selectedIncidentId = params['incident'];
      }
      this.loadReportData();
    });
  }

  onIncidentSelect(id: string): void {
    this.selectedIncidentId = id;
    this.loadReportData();
  }

  loadReportData(): void {
    this.selectedIncident = this.state.getIncidentById(this.selectedIncidentId) || this.state.incidents()[0];
    if (this.selectedIncident) {
      this.targetEndpoint = this.state.getEndpointById(this.selectedIncident.endpointId);
      this.timeline = this.state.getTimelineForIncident(this.selectedIncident.id);
      this.evidenceList = this.state.getEvidenceForIncident(this.selectedIncident.id);
    }
  }

  getRuleTitle(ruleId: string): string {
    const r = this.state.getRuleById(ruleId);
    return r ? r.title : ruleId;
  }

  getRuleSeverity(ruleId: string): string {
    const r = this.state.getRuleById(ruleId);
    return r ? r.severity : 'High';
  }

  getRuleDescription(ruleId: string): string {
    const r = this.state.getRuleById(ruleId);
    return r ? r.description : '';
  }

  printReport(): void {
    window.print();
  }

  exportReportJson(): void {
    const reportData = {
      title: 'ARGUS Forensic Investigation Report',
      generatedAt: this.currentDate,
      incident: this.selectedIncident,
      endpoint: this.targetEndpoint,
      timeline: this.timeline,
      evidence: this.evidenceList
    };

    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(reportData, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `ARGUS_report_${this.selectedIncident?.incidentNumber || 'case'}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
    this.state.showToast('Report Exported', 'Forensic dossier JSON successfully saved.', 'success');
  }
}


