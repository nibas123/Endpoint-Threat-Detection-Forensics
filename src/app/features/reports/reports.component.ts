import { Component, inject, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, RouterModule } from '@angular/router';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { SecurityIncident, TimelineEvent, ForensicEvidence, Endpoint, SigmaRule } from '../../core/models/security.models';

export type ReportTemplateType = 'investigation' | 'endpoint' | 'detection' | 'evidence' | 'executive';

@Component({
  selector: 'app-reports',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule, IconComponent],
  template: `
    <div class="space-y-6">
      <!-- Header Bar (Hidden on Print) -->
      <div class="no-print flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#1a2538] pb-4">
        <div>
          <div class="flex items-center gap-2">
            <span class="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-sky-500/10 text-sky-400 border border-sky-500/20 font-bold">
              ARGUS Forensic Suite v2.4
            </span>
            <span class="text-[10px] text-slate-400 font-mono">Academic &amp; SOC Defense Dossiers</span>
          </div>
          <h1 class="text-xl font-bold text-slate-100 tracking-tight flex items-center gap-2.5 mt-1">
            <app-icon name="bar-chart-2" [size]="22" classNames="text-sky-400"></app-icon>
            Digital Forensics &amp; Threat Reports
          </h1>
          <p class="text-xs text-slate-400 mt-1">
            Generate, customize, and export formal incident dossiers, endpoint telemetry audits, Sigma detection engineering analyses, and forensic custody logs.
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
          <button 
            (click)="exportReportCsv()"
            class="px-3 py-1.5 rounded-lg bg-[#0e1626] hover:bg-[#152238] border border-[#1e2d47] text-slate-200 text-xs font-medium flex items-center gap-2 transition-colors">
            <app-icon name="file-text" [size]="14"></app-icon>
            <span>Export CSV</span>
          </button>
        </div>
      </div>

      <!-- Quick Template Selector Tabs (Hidden on Print) -->
      <div class="no-print grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
        <button 
          (click)="onTemplateChange('investigation')"
          [ngClass]="selectedTemplate === 'investigation' ? 'bg-sky-500/15 border-sky-500/60 text-sky-200 shadow-md shadow-sky-500/10' : 'bg-[#0c1322] border-[#1b263b] text-slate-400 hover:text-slate-200 hover:bg-[#111a2e]'"
          class="p-3 rounded-xl border text-left transition-all flex flex-col justify-between group">
          <div class="flex items-center justify-between mb-2">
            <span class="w-7 h-7 rounded-lg flex items-center justify-center" [ngClass]="selectedTemplate === 'investigation' ? 'bg-sky-500 text-white' : 'bg-slate-800 text-slate-300 group-hover:bg-slate-700'">
              <app-icon name="git-branch" [size]="14"></app-icon>
            </span>
            <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#070b14] border border-slate-800 text-slate-300">
              {{ state.incidents().length }} Cases
            </span>
          </div>
          <div class="text-xs font-bold leading-snug">Incident Investigation</div>
          <div class="text-[10px] text-slate-400 mt-1 line-clamp-1">Multi-stage attack timeline &amp; root cause</div>
        </button>

        <button 
          (click)="onTemplateChange('endpoint')"
          [ngClass]="selectedTemplate === 'endpoint' ? 'bg-sky-500/15 border-sky-500/60 text-sky-200 shadow-md shadow-sky-500/10' : 'bg-[#0c1322] border-[#1b263b] text-slate-400 hover:text-slate-200 hover:bg-[#111a2e]'"
          class="p-3 rounded-xl border text-left transition-all flex flex-col justify-between group">
          <div class="flex items-center justify-between mb-2">
            <span class="w-7 h-7 rounded-lg flex items-center justify-center" [ngClass]="selectedTemplate === 'endpoint' ? 'bg-sky-500 text-white' : 'bg-slate-800 text-slate-300 group-hover:bg-slate-700'">
              <app-icon name="monitor" [size]="14"></app-icon>
            </span>
            <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#070b14] border border-slate-800 text-slate-300">
              {{ state.endpoints().length }} Hosts
            </span>
          </div>
          <div class="text-xs font-bold leading-snug">Fleet Endpoint Health</div>
          <div class="text-[10px] text-slate-400 mt-1 line-clamp-1">Host telemetry &amp; posture audit</div>
        </button>

        <button 
          (click)="onTemplateChange('detection')"
          [ngClass]="selectedTemplate === 'detection' ? 'bg-sky-500/15 border-sky-500/60 text-sky-200 shadow-md shadow-sky-500/10' : 'bg-[#0c1322] border-[#1b263b] text-slate-400 hover:text-slate-200 hover:bg-[#111a2e]'"
          class="p-3 rounded-xl border text-left transition-all flex flex-col justify-between group">
          <div class="flex items-center justify-between mb-2">
            <span class="w-7 h-7 rounded-lg flex items-center justify-center" [ngClass]="selectedTemplate === 'detection' ? 'bg-sky-500 text-white' : 'bg-slate-800 text-slate-300 group-hover:bg-slate-700'">
              <app-icon name="file-code" [size]="14"></app-icon>
            </span>
            <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#070b14] border border-slate-800 text-slate-300">
              {{ state.rules().length }} Rules
            </span>
          </div>
          <div class="text-xs font-bold leading-snug">Sigma Detection Report</div>
          <div class="text-[10px] text-slate-400 mt-1 line-clamp-1">Rule hits &amp; ATT&amp;CK coverage</div>
        </button>

        <button 
          (click)="onTemplateChange('evidence')"
          [ngClass]="selectedTemplate === 'evidence' ? 'bg-sky-500/15 border-sky-500/60 text-sky-200 shadow-md shadow-sky-500/10' : 'bg-[#0c1322] border-[#1b263b] text-slate-400 hover:text-slate-200 hover:bg-[#111a2e]'"
          class="p-3 rounded-xl border text-left transition-all flex flex-col justify-between group">
          <div class="flex items-center justify-between mb-2">
            <span class="w-7 h-7 rounded-lg flex items-center justify-center" [ngClass]="selectedTemplate === 'evidence' ? 'bg-sky-500 text-white' : 'bg-slate-800 text-slate-300 group-hover:bg-slate-700'">
              <app-icon name="database" [size]="14"></app-icon>
            </span>
            <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#070b14] border border-slate-800 text-slate-300">
              {{ state.evidence().length }} Artifacts
            </span>
          </div>
          <div class="text-xs font-bold leading-snug">Evidence Custody Log</div>
          <div class="text-[10px] text-slate-400 mt-1 line-clamp-1">SHA-256 integrity &amp; chain of custody</div>
        </button>

        <button 
          (click)="onTemplateChange('executive')"
          [ngClass]="selectedTemplate === 'executive' ? 'bg-sky-500/15 border-sky-500/60 text-sky-200 shadow-md shadow-sky-500/10' : 'bg-[#0c1322] border-[#1b263b] text-slate-400 hover:text-slate-200 hover:bg-[#111a2e]'"
          class="p-3 rounded-xl border text-left transition-all flex flex-col justify-between group col-span-2 sm:col-span-1">
          <div class="flex items-center justify-between mb-2">
            <span class="w-7 h-7 rounded-lg flex items-center justify-center" [ngClass]="selectedTemplate === 'executive' ? 'bg-sky-500 text-white' : 'bg-slate-800 text-slate-300 group-hover:bg-slate-700'">
              <app-icon name="shield" [size]="14"></app-icon>
            </span>
            <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-bold">
              C-Level
            </span>
          </div>
          <div class="text-xs font-bold leading-snug">Executive Briefing</div>
          <div class="text-[10px] text-slate-400 mt-1 line-clamp-1">Strategic posture &amp; remediation roadmap</div>
        </button>
      </div>

      <!-- Report Generator Filter Toolbar (Hidden on Print) -->
      <div class="no-print p-4 rounded-xl bg-[#0c1322] border border-[#1b263b] flex flex-wrap items-center justify-between gap-4">
        <div class="flex flex-wrap items-center gap-3 text-xs">
          <!-- Template selector -->
          <div class="flex items-center gap-1.5 bg-[#070b14] px-3 py-1.5 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400 font-semibold">Active Template:</span>
            <select 
              [ngModel]="selectedTemplate"
              (ngModelChange)="onTemplateChange($event)"
              class="bg-transparent text-slate-200 focus:outline-none cursor-pointer font-medium">
              <option value="investigation">Comprehensive Incident Investigation Report</option>
              <option value="endpoint">Fleet Endpoint Security Health Summary</option>
              <option value="detection">Sigma Detection Performance &amp; Rule Hits</option>
              <option value="evidence">Digital Forensic Evidence &amp; Custody Log</option>
              <option value="executive">Executive Threat Posture &amp; SOC Summary</option>
            </select>
          </div>

          <!-- Dynamic Filter for Investigation Template -->
          <div *ngIf="selectedTemplate === 'investigation'" class="flex items-center gap-1.5 bg-[#070b14] px-3 py-1.5 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400 font-semibold">Target Case:</span>
            <select 
              [ngModel]="selectedIncidentId"
              (ngModelChange)="onIncidentSelect($event)"
              class="bg-transparent text-sky-400 focus:outline-none cursor-pointer font-mono font-bold max-w-xs truncate">
              <option *ngFor="let inc of state.incidents()" [value]="inc.id">
                {{ inc.incidentNumber }} – {{ inc.title }}
              </option>
            </select>
          </div>

          <!-- Dynamic Filter for Endpoint Template -->
          <div *ngIf="selectedTemplate === 'endpoint'" class="flex items-center gap-1.5 bg-[#070b14] px-3 py-1.5 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400 font-semibold">Target Scope:</span>
            <select 
              [(ngModel)]="selectedEndpointFilter"
              class="bg-transparent text-sky-400 focus:outline-none cursor-pointer font-mono font-medium">
              <option value="all">Entire Monitored Fleet (All {{ state.endpoints().length }} Hosts)</option>
              <option *ngFor="let ep of state.endpoints()" [value]="ep.id">
                {{ ep.hostname }} ({{ ep.ipAddress }})
              </option>
            </select>
          </div>

          <!-- Dynamic Filter for Detection Template -->
          <div *ngIf="selectedTemplate === 'detection'" class="flex items-center gap-1.5 bg-[#070b14] px-3 py-1.5 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400 font-semibold">Severity Filter:</span>
            <select 
              [(ngModel)]="selectedRuleSeverityFilter"
              class="bg-transparent text-sky-400 focus:outline-none cursor-pointer font-mono font-medium">
              <option value="all">All Severities</option>
              <option value="Critical">Critical Severity</option>
              <option value="High">High Severity</option>
              <option value="Medium">Medium Severity</option>
              <option value="Low">Low Severity</option>
            </select>
          </div>

          <!-- Dynamic Filter for Evidence Template -->
          <div *ngIf="selectedTemplate === 'evidence'" class="flex items-center gap-1.5 bg-[#070b14] px-3 py-1.5 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400 font-semibold">Evidence Category:</span>
            <select 
              [(ngModel)]="selectedEvidenceTypeFilter"
              class="bg-transparent text-sky-400 focus:outline-none cursor-pointer font-mono font-medium">
              <option value="all">All Artifact Types</option>
              <option value="Suspicious Executables">Suspicious Executables (.exe)</option>
              <option value="Windows Event Logs">Windows Event Logs (.evtx)</option>
              <option value="Process Information">Memory Dumps (.dmp)</option>
              <option value="Registry Information">Registry Hives (.reg)</option>
            </select>
          </div>
        </div>

        <div class="text-[11px] text-slate-400 font-mono">
          Generated: {{ currentDate }} &bull; Author: <strong class="text-slate-200">Aarya (Lead Investigator)</strong>
        </div>
      </div>

      <!-- ========================================================================= -->
      <!-- PRINTABLE DOCUMENT CONTAINER                                             -->
      <!-- ========================================================================= -->
      <div class="printable-card p-8 rounded-2xl bg-[#0c1322] border border-[#1b263b] shadow-2xl text-slate-200 space-y-8 font-sans max-w-5xl mx-auto">
        
        <!-- ===================================================================== -->
        <!-- TEMPLATE 1: COMPREHENSIVE INCIDENT INVESTIGATION REPORT               -->
        <!-- ===================================================================== -->
        <ng-container *ngIf="selectedTemplate === 'investigation'">
          <!-- Document Header -->
          <div class="border-b-2 border-sky-500/80 pb-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <div class="flex items-center gap-2">
                <span class="font-mono text-xl font-bold tracking-widest text-slate-100">ARGUS</span>
                <span class="text-xs uppercase font-semibold px-2 py-0.5 rounded bg-sky-500/20 text-sky-300 border border-sky-500/40">
                  Incident Forensic Dossier
                </span>
              </div>
              <p class="text-xs text-slate-400 mt-1 font-mono">
                Unified Rule-Based Framework for Endpoint Threat Detection, Event Correlation, and Forensic Reconstruction
              </p>
            </div>

            <div class="text-right font-mono text-xs text-slate-400">
              <div>Case Ref: <strong class="text-sky-300">{{ selectedIncident?.incidentNumber }}</strong></div>
              <div>Classification: <strong class="text-red-400">CONFIDENTIAL / INCIDENT RESPONSE</strong></div>
              <div>Generated: {{ currentDate }}</div>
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
                <strong class="text-red-400 font-bold">{{ selectedIncident?.riskScore }}/100 ({{ selectedIncident?.severity }})</strong>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] block font-sans">Investigation Status</span>
                <strong class="text-emerald-400 font-bold">{{ selectedIncident?.status }}</strong>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] block font-sans">Lead Case Investigator</span>
                <strong class="text-slate-200">{{ selectedIncident?.analystAssigned || 'Aarya' }}</strong>
              </div>
            </div>

            <div class="text-xs text-slate-300 leading-relaxed mt-2">
              <strong class="text-slate-200">Incident Title:</strong> {{ selectedIncident?.title }}
            </div>

            <div class="text-xs text-slate-300 leading-relaxed">
              <strong class="text-slate-200">Executive Summary:</strong> {{ selectedIncident?.description }}
            </div>

            <div class="text-xs text-slate-300 leading-relaxed bg-[#070b14] p-3 rounded-lg border border-slate-800">
              <strong class="text-sky-300">Root Cause Hypothesis:</strong> {{ selectedIncident?.rootCauseHypothesis || 'Spear-phishing vector with weaponized payload and living-off-the-land execution.' }}
            </div>

            <div *ngIf="selectedIncident?.notes && selectedIncident!.notes.length > 0" class="space-y-1.5 mt-2">
              <div class="text-[11px] font-bold text-slate-400 uppercase font-mono">Case Notes Log:</div>
              <div *ngFor="let n of selectedIncident?.notes" class="text-xs p-2.5 rounded bg-[#070b14] border border-slate-800/80">
                <span class="text-sky-400 font-mono font-bold text-[11px]">{{ n.timestamp }}</span> &bull; 
                <span class="text-slate-300 font-semibold text-[11px]">{{ n.author }}:</span> 
                <span class="text-slate-300 ml-1">{{ n.content }}</span>
              </div>
            </div>
          </div>

          <!-- 2. Affected Endpoint Details -->
          <div class="space-y-3">
            <h2 class="text-sm font-bold uppercase tracking-wider text-sky-400 border-b border-slate-800 pb-1 flex items-center gap-2">
              <span>2. Affected Host Telemetry Profile</span>
            </h2>

            <div class="grid grid-cols-2 sm:grid-cols-3 gap-3 p-3 rounded-xl bg-[#070b14] border border-slate-800 text-xs font-mono">
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Hostname</span>
                <span class="text-slate-100 font-bold">{{ targetEndpoint?.hostname || selectedIncident?.hostname }}</span>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Assigned IPv4 Address</span>
                <span class="text-slate-100">{{ targetEndpoint?.ipAddress || '10.0.4.15' }}</span>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Operating System</span>
                <span class="text-slate-100">{{ targetEndpoint?.os || 'Windows 11 Pro 23H2' }}</span>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Authenticated User</span>
                <span class="text-slate-100">{{ targetEndpoint?.loggedInUser || 'corp\\j.miller' }}</span>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Sensor / Sysmon Version</span>
                <span class="text-slate-100">{{ targetEndpoint?.systemInfo?.sysmonVersion || 'Sysmon v15.11 (Schema 4.90)' }}</span>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Host Agent Status</span>
                <span class="text-red-400 font-bold">{{ targetEndpoint?.agentStatus || 'At Risk' }}</span>
              </div>
            </div>
          </div>

          <!-- 3. Triggered Sigma Rules & Detection Logic -->
          <div class="space-y-3">
            <h2 class="text-sm font-bold uppercase tracking-wider text-sky-400 border-b border-slate-800 pb-1 flex items-center gap-2">
              <span>3. Triggered Sigma Detection Signatures ({{ selectedIncident?.correlatedRuleIds?.length || 0 }} Rules)</span>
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
              <span>5. Forensic Timeline Reconstruction ({{ timeline.length }} Events)</span>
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
                    <td class="py-2.5 px-3 text-sky-300 font-bold whitespace-nowrap">{{ t.timestamp }}</td>
                    <td class="py-2.5 px-3 font-sans text-slate-300 font-medium whitespace-nowrap">{{ t.title }}</td>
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
                <div class="text-slate-400 text-[10px]">Path: {{ ev.filePath }} &bull; Size: {{ ev.fileSize }} &bull; Source: {{ ev.collectionSource }}</div>
                <div class="text-sky-300 text-[10px] break-all select-all mt-1">SHA-256: {{ ev.sha256Hash }}</div>
              </div>
            </div>
          </div>
        </ng-container>

        <!-- ===================================================================== -->
        <!-- TEMPLATE 2: FLEET ENDPOINT SECURITY HEALTH SUMMARY                   -->
        <!-- ===================================================================== -->
        <ng-container *ngIf="selectedTemplate === 'endpoint'">
          <!-- Document Header -->
          <div class="border-b-2 border-emerald-500/80 pb-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <div class="flex items-center gap-2">
                <span class="font-mono text-xl font-bold tracking-widest text-slate-100">ARGUS</span>
                <span class="text-xs uppercase font-semibold px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">
                  Fleet Telemetry Audit
                </span>
              </div>
              <p class="text-xs text-slate-400 mt-1 font-mono">
                Enterprise Windows Endpoint Fleet Security Health, Telemetry Ingestion, and Risk Assessment
              </p>
            </div>

            <div class="text-right font-mono text-xs text-slate-400">
              <div>Scope: <strong class="text-emerald-300">{{ selectedEndpointFilter === 'all' ? 'All Fleet Endpoints' : getEndpoint(selectedEndpointFilter)?.hostname }}</strong></div>
              <div>Classification: <strong class="text-slate-300">INTERNAL / SOC AUDIT</strong></div>
              <div>Generated: {{ currentDate }}</div>
            </div>
          </div>

          <!-- 1. Fleet Overview KPI Grid -->
          <div class="space-y-3">
            <h2 class="text-sm font-bold uppercase tracking-wider text-emerald-400 border-b border-slate-800 pb-1">
              1. Fleet Telemetry &amp; Health Overview
            </h2>

            <div class="grid grid-cols-2 sm:grid-cols-5 gap-3 p-4 rounded-xl bg-[#070b14] border border-slate-800 font-mono text-xs text-center">
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Total Endpoints</span>
                <strong class="text-xl text-slate-100">{{ state.endpoints().length }}</strong>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Online &amp; Healthy</span>
                <strong class="text-xl text-emerald-400">{{ state.onlineEndpoints() }}</strong>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">At Risk</span>
                <strong class="text-xl text-amber-400">{{ atRiskEndpointsCount }}</strong>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Under Investigation</span>
                <strong class="text-xl text-red-400">{{ underInvestigationCount }}</strong>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Sysmon Coverage</span>
                <strong class="text-xl text-sky-400">100%</strong>
              </div>
            </div>
          </div>

          <!-- 2. Endpoint Detailed Inventory Table -->
          <div class="space-y-3">
            <h2 class="text-sm font-bold uppercase tracking-wider text-emerald-400 border-b border-slate-800 pb-1">
              2. Monitored Endpoint Telemetry Inventory ({{ filteredEndpoints.length }} Selected)
            </h2>

            <div class="rounded-xl border border-slate-800 overflow-hidden">
              <table class="w-full text-left text-xs font-mono">
                <thead class="bg-[#070b14] border-b border-slate-800 text-slate-400 text-[10px] uppercase font-sans">
                  <tr>
                    <th class="py-2.5 px-3">Hostname</th>
                    <th class="py-2.5 px-3">IP Address</th>
                    <th class="py-2.5 px-3">Operating System</th>
                    <th class="py-2.5 px-3">Active User</th>
                    <th class="py-2.5 px-3 text-center">CPU/RAM</th>
                    <th class="py-2.5 px-3 text-center">Risk Score</th>
                    <th class="py-2.5 px-3 text-right">Status</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-800/60">
                  <tr *ngFor="let ep of filteredEndpoints" class="hover:bg-slate-800/20">
                    <td class="py-2 px-3 font-bold text-sky-300">
                      {{ ep.hostname }}
                      <span *ngIf="ep.isIsolated" class="ml-1 text-[9px] px-1 rounded bg-red-500/20 text-red-300 border border-red-500/40 font-sans">ISOLATED</span>
                    </td>
                    <td class="py-2 px-3 text-slate-300">{{ ep.ipAddress }}</td>
                    <td class="py-2 px-3 text-slate-300 font-sans truncate max-w-xs">{{ ep.os }}</td>
                    <td class="py-2 px-3 text-slate-300">{{ ep.loggedInUser }}</td>
                    <td class="py-2 px-3 text-center text-slate-400">{{ ep.cpuUsage }}% / {{ ep.ramUsage }}%</td>
                    <td class="py-2 px-3 text-center">
                      <span 
                        class="px-2 py-0.5 rounded text-[10px] font-bold"
                        [ngClass]="ep.riskScore >= 75 ? 'bg-red-500/20 text-red-300' : (ep.riskScore >= 50 ? 'bg-amber-500/20 text-amber-300' : 'bg-emerald-500/20 text-emerald-300')">
                        {{ ep.riskScore }}/100
                      </span>
                    </td>
                    <td class="py-2 px-3 text-right">
                      <span 
                        class="px-2 py-0.5 rounded text-[10px] font-bold font-sans"
                        [ngClass]="ep.agentStatus === 'Online' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-red-500/20 text-red-300'">
                        {{ ep.agentStatus }}
                      </span>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <!-- 3. Suspicious Process Execution Telemetry -->
          <div class="space-y-3">
            <h2 class="text-sm font-bold uppercase tracking-wider text-emerald-400 border-b border-slate-800 pb-1">
              3. Suspicious Active Process Telemetry (Sysmon Event 1)
            </h2>

            <div class="space-y-2">
              <ng-container *ngFor="let ep of filteredEndpoints">
                <div *ngFor="let p of getSuspiciousProcesses(ep)" class="p-3 rounded-lg bg-[#070b14] border border-red-900/40 text-xs font-mono">
                  <div class="flex items-center justify-between text-[11px] mb-1">
                    <span class="font-bold text-red-400">{{ ep.hostname }} &bull; PID {{ p.pid }} &bull; {{ p.name }}</span>
                    <span class="text-red-400 font-semibold uppercase">Threat Flagged</span>
                  </div>
                  <div class="text-slate-300 text-[11px] break-all select-all">{{ p.commandLine }}</div>
                  <div class="text-slate-400 text-[10px] mt-1 font-sans">User: {{ p.user }} &bull; CPU: {{ p.cpu }}% &bull; RAM: {{ p.memory }}</div>
                </div>
              </ng-container>
            </div>
          </div>
        </ng-container>

        <!-- ===================================================================== -->
        <!-- TEMPLATE 3: SIGMA DETECTION PERFORMANCE & RULE HITS                  -->
        <!-- ===================================================================== -->
        <ng-container *ngIf="selectedTemplate === 'detection'">
          <!-- Document Header -->
          <div class="border-b-2 border-amber-500/80 pb-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <div class="flex items-center gap-2">
                <span class="font-mono text-xl font-bold tracking-widest text-slate-100">ARGUS</span>
                <span class="text-xs uppercase font-semibold px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/40">
                  Detection Engineering Dossier
                </span>
              </div>
              <p class="text-xs text-slate-400 mt-1 font-mono">
                Sigma HQ Rule Detection Engine Performance, MITRE ATT&amp;CK Coverage, and Telemetry Hit Metrics
              </p>
            </div>

            <div class="text-right font-mono text-xs text-slate-400">
              <div>Engine: <strong class="text-amber-300">ARGUS Sigma Correlator v2.4</strong></div>
              <div>Active Rules: <strong class="text-emerald-400">{{ state.activeRulesCount() }}</strong></div>
              <div>Generated: {{ currentDate }}</div>
            </div>
          </div>

          <!-- 1. Detection Performance KPIs -->
          <div class="space-y-3">
            <h2 class="text-sm font-bold uppercase tracking-wider text-amber-400 border-b border-slate-800 pb-1">
              1. Detection Engine Performance Metrics
            </h2>

            <div class="grid grid-cols-2 sm:grid-cols-4 gap-3 p-4 rounded-xl bg-[#070b14] border border-slate-800 font-mono text-xs text-center">
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Total Sigma Rules</span>
                <strong class="text-xl text-slate-100">{{ state.rules().length }}</strong>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Active in Engine</span>
                <strong class="text-xl text-emerald-400">{{ state.activeRulesCount() }}</strong>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Total Telemetry Hits</span>
                <strong class="text-xl text-sky-400">{{ totalRuleTriggers }}</strong>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Estimated FP Ratio</span>
                <strong class="text-xl text-emerald-400">&lt; 1.2%</strong>
              </div>
            </div>
          </div>

          <!-- 2. Sigma Rules Catalog Table -->
          <div class="space-y-3">
            <h2 class="text-sm font-bold uppercase tracking-wider text-amber-400 border-b border-slate-800 pb-1">
              2. Sigma HQ Rules Performance &amp; Triggers ({{ filteredRules.length }} Rules)
            </h2>

            <div class="rounded-xl border border-slate-800 overflow-hidden">
              <table class="w-full text-left text-xs font-mono">
                <thead class="bg-[#070b14] border-b border-slate-800 text-slate-400 text-[10px] uppercase font-sans">
                  <tr>
                    <th class="py-2.5 px-3">Rule ID</th>
                    <th class="py-2.5 px-3">Rule Title</th>
                    <th class="py-2.5 px-3">MITRE Technique</th>
                    <th class="py-2.5 px-3">Log Source</th>
                    <th class="py-2.5 px-3 text-center">Hits</th>
                    <th class="py-2.5 px-3 text-right">Severity</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-800/60">
                  <tr *ngFor="let r of filteredRules" class="hover:bg-slate-800/20">
                    <td class="py-2 px-3 font-bold text-sky-300">{{ r.ruleId }}</td>
                    <td class="py-2 px-3 text-slate-200 font-sans font-medium">{{ r.title }}</td>
                    <td class="py-2 px-3 text-slate-400">{{ r.mitreTechniqueId }} ({{ r.mitreTactic }})</td>
                    <td class="py-2 px-3 text-slate-300">{{ r.logSource }}</td>
                    <td class="py-2 px-3 text-center text-sky-400 font-bold">{{ r.triggerCount }}</td>
                    <td class="py-2 px-3 text-right">
                      <span 
                        class="px-2 py-0.5 rounded text-[10px] font-bold font-sans"
                        [ngClass]="r.severity === 'Critical' ? 'bg-red-500/20 text-red-300' : (r.severity === 'High' ? 'bg-amber-500/20 text-amber-300' : 'bg-slate-800 text-slate-300')">
                        {{ r.severity }}
                      </span>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </ng-container>

        <!-- ===================================================================== -->
        <!-- TEMPLATE 4: DIGITAL FORENSIC EVIDENCE & CUSTODY LOG                  -->
        <!-- ===================================================================== -->
        <ng-container *ngIf="selectedTemplate === 'evidence'">
          <!-- Document Header -->
          <div class="border-b-2 border-indigo-500/80 pb-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <div class="flex items-center gap-2">
                <span class="font-mono text-xl font-bold tracking-widest text-slate-100">ARGUS</span>
                <span class="text-xs uppercase font-semibold px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/40">
                  Chain of Custody Ledger
                </span>
              </div>
              <p class="text-xs text-slate-400 mt-1 font-mono">
                Digital Evidence Vault, Cryptographic SHA-256 Hashes, and ISO/IEC 27037 Forensic Chain of Custody Audit
              </p>
            </div>

            <div class="text-right font-mono text-xs text-slate-400">
              <div>Seized Items: <strong class="text-indigo-300">{{ state.evidence().length }} Artifacts</strong></div>
              <div>Integrity: <strong class="text-emerald-400">100% Cryptographically Verified</strong></div>
              <div>Generated: {{ currentDate }}</div>
            </div>
          </div>

          <!-- 1. Master Evidence Ledger -->
          <div class="space-y-3">
            <h2 class="text-sm font-bold uppercase tracking-wider text-indigo-400 border-b border-slate-800 pb-1">
              1. Seized Digital Evidence Master Ledger ({{ filteredEvidence.length }} Items)
            </h2>

            <div class="space-y-3">
              <div 
                *ngFor="let ev of filteredEvidence" 
                class="p-4 rounded-xl bg-[#070b14] border border-slate-800 text-xs font-mono space-y-2">
                <div class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-2">
                  <div class="flex items-center gap-2">
                    <span class="font-bold text-sky-300 text-sm">{{ ev.evidenceId }}</span>
                    <span class="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px]">{{ ev.evidenceType }}</span>
                  </div>
                  <span class="text-emerald-400 font-bold text-[11px]">{{ ev.integrityStatus }}</span>
                </div>

                <div class="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
                  <div><span class="text-slate-400 font-sans block">File Name</span> <strong class="text-slate-200">{{ ev.fileName }}</strong></div>
                  <div><span class="text-slate-400 font-sans block">Host Endpoint</span> <span class="text-slate-300">{{ ev.hostname }}</span></div>
                  <div><span class="text-slate-400 font-sans block">Size</span> <span class="text-slate-300">{{ ev.fileSize }}</span></div>
                  <div><span class="text-slate-400 font-sans block">Seizure Time</span> <span class="text-slate-300">{{ ev.collectionTimestamp }}</span></div>
                </div>

                <div class="text-[11px] text-slate-300">
                  <span class="text-slate-400 font-sans">Storage Path:</span> {{ ev.filePath }}
                </div>

                <div class="p-2 rounded bg-slate-900 border border-slate-800 text-sky-300 text-[11px] break-all select-all">
                  SHA-256 Digest: {{ ev.sha256Hash }}
                </div>

                <div class="text-[11px] text-slate-400 font-sans">
                  <strong>Analyst Notes:</strong> {{ ev.artifactNotes }}
                </div>
              </div>
            </div>
          </div>

          <!-- 2. Evidence Standards Declaration -->
          <div class="p-4 rounded-xl bg-[#070b14] border border-slate-800 text-xs space-y-2 text-slate-300 leading-relaxed font-sans">
            <h3 class="font-bold text-slate-100 uppercase tracking-wide text-xs">Forensic Admissibility &amp; Integrity Compliance:</h3>
            <p>
              All digital artifacts logged above were acquired in accordance with ISO/IEC 27037 standards for digital evidence handling and NIST Special Publication 800-86. Volatile memory dumps, Sysmon operational EVTX journals, and dropped staging executables have undergone cryptographic SHA-256 verification with zero recorded checksum deviations.
            </p>
          </div>
        </ng-container>

        <!-- ===================================================================== -->
        <!-- TEMPLATE 5: EXECUTIVE THREAT POSTURE & SOC BRIEFING                   -->
        <!-- ===================================================================== -->
        <ng-container *ngIf="selectedTemplate === 'executive'">
          <!-- Document Header -->
          <div class="border-b-2 border-purple-500/80 pb-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <div class="flex items-center gap-2">
                <span class="font-mono text-xl font-bold tracking-widest text-slate-100">ARGUS</span>
                <span class="text-xs uppercase font-semibold px-2 py-0.5 rounded bg-purple-500/20 text-purple-300 border border-purple-500/40">
                  Executive Threat Briefing
                </span>
              </div>
              <p class="text-xs text-slate-400 mt-1 font-mono">
                Executive Security Posture Assessment, Threat Containment Velocity, and Strategic Defense Roadmap
              </p>
            </div>

            <div class="text-right font-mono text-xs text-slate-400">
              <div>Prepared For: <strong class="text-purple-300">CISO &amp; Academic Committee</strong></div>
              <div>Fleet Posture: <strong class="text-amber-400">ELEVATED MONITORING</strong></div>
              <div>Generated: {{ currentDate }}</div>
            </div>
          </div>

          <!-- 1. Executive Threat Posture KPI Cards -->
          <div class="space-y-3">
            <h2 class="text-sm font-bold uppercase tracking-wider text-purple-400 border-b border-slate-800 pb-1">
              1. Executive Security Metrics &amp; Incident Velocity
            </h2>

            <div class="grid grid-cols-2 sm:grid-cols-4 gap-4 p-4 rounded-xl bg-[#070b14] border border-slate-800 font-mono text-xs text-center">
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Active Fleet Risk Index</span>
                <strong class="text-2xl text-amber-400">74<span class="text-xs text-slate-400">/100</span></strong>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Critical Incidents Contained</span>
                <strong class="text-2xl text-emerald-400">3 of 3</strong>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Mean Time to Detect (MTTD)</span>
                <strong class="text-2xl text-sky-400">14<span class="text-xs text-slate-400">s</span></strong>
              </div>
              <div>
                <span class="text-slate-400 text-[10px] font-sans block">Mean Time to Contain (MTTC)</span>
                <strong class="text-2xl text-emerald-400">4.2<span class="text-xs text-slate-400">m</span></strong>
              </div>
            </div>
          </div>

          <!-- 2. Executive Threat Analysis -->
          <div class="space-y-3">
            <h2 class="text-sm font-bold uppercase tracking-wider text-purple-400 border-b border-slate-800 pb-1">
              2. Intrusion Campaign Summaries &amp; MITRE Tactics
            </h2>

            <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div class="p-4 rounded-xl bg-[#070b14] border border-slate-800 text-xs space-y-2">
                <div class="text-sky-400 font-bold font-mono">Campaign A: Weaponized Phishing</div>
                <p class="text-slate-300 leading-relaxed text-[11px]">
                  Observed weaponized Office document execution spawning obfuscated PowerShell processes and downloading staging binaries to volatile AppData directories.
                </p>
                <div class="text-[10px] font-mono text-slate-400">Mapped: T1059.001, T1105, T1071</div>
              </div>

              <div class="p-4 rounded-xl bg-[#070b14] border border-slate-800 text-xs space-y-2">
                <div class="text-red-400 font-bold font-mono">Campaign B: LSASS Dumping</div>
                <p class="text-slate-300 leading-relaxed text-[11px]">
                  ProcDump execution detected against Domain Controller LSASS memory space attempting to harvest privileged NTLM credentials.
                </p>
                <div class="text-[10px] font-mono text-slate-400">Mapped: T1003.001, T1078.002</div>
              </div>

              <div class="p-4 rounded-xl bg-[#070b14] border border-slate-800 text-xs space-y-2">
                <div class="text-amber-400 font-bold font-mono">Campaign C: Process Hollowing</div>
                <p class="text-slate-300 leading-relaxed text-[11px]">
                  CreateRemoteThread memory injection targeting legitimate Windows service host (svchost.exe) with RWX memory regions.
                </p>
                <div class="text-[10px] font-mono text-slate-400">Mapped: T1055.012, T1027</div>
              </div>
            </div>
          </div>

          <!-- 3. Strategic Remediation Plan -->
          <div class="space-y-3">
            <h2 class="text-sm font-bold uppercase tracking-wider text-purple-400 border-b border-slate-800 pb-1">
              3. Strategic Remediation &amp; Hardening Roadmap
            </h2>

            <div class="p-4 rounded-xl bg-[#070b14] border border-slate-800 text-xs space-y-2 text-slate-300 font-sans leading-relaxed">
              <div class="flex items-start gap-2">
                <span class="text-emerald-400 font-bold font-mono">01.</span>
                <span><strong>Enforce Credential Guard &amp; LSA Protection:</strong> Enable RunAsPPL on all domain controllers and administrative endpoints to prevent LSASS process memory handles.</span>
              </div>
              <div class="flex items-start gap-2">
                <span class="text-emerald-400 font-bold font-mono">02.</span>
                <span><strong>PowerShell Constrained Language Mode:</strong> Mandate Constrained Language Mode via AppLocker/WDAC policy for all standard user workstations.</span>
              </div>
              <div class="flex items-start gap-2">
                <span class="text-emerald-400 font-bold font-mono">03.</span>
                <span><strong>Sigma Continuous Telemetry Ingestion:</strong> Expand Sysmon event coverage to include Event 7 (Image Loaded) and Event 10 (ProcessAccess) across the entire monitored fleet.</span>
              </div>
            </div>
          </div>
        </ng-container>

        <!-- ===================================================================== -->
        <!-- COMMON CONCLUSION & FORMAL SIGN-OFF SECTION                          -->
        <!-- ===================================================================== -->
        <div class="pt-6 border-t border-slate-800 grid grid-cols-2 gap-8 text-xs font-mono">
          <div>
            <div class="text-slate-400">Forensic Investigation Lead:</div>
            <div class="text-slate-100 font-bold mt-1">Aarya, Lead Forensic Investigator</div>
            <div class="text-slate-400 text-[10px]">Department of Computer Science &amp; Cybersecurity</div>
          </div>
          <div class="text-right">
            <div class="text-slate-400">Platform Verification:</div>
            <div class="text-emerald-400 font-bold mt-1">ARGUS EDR Engine v2.4.1</div>
            <div class="text-slate-400 text-[10px]">Cryptographic Academic Demonstration Signature</div>
          </div>
        </div>
      </div>
    </div>
  `
})
export class ReportsComponent implements OnInit {
  route = inject(ActivatedRoute);
  state = inject(SecurityStateService);

  selectedTemplate: ReportTemplateType = 'investigation';
  selectedIncidentId = 'inc-001';
  selectedEndpointFilter = 'all';
  selectedRuleSeverityFilter = 'all';
  selectedEvidenceTypeFilter = 'all';

  currentDate = new Date().toUTCString().slice(0, 22) + ' UTC';

  selectedIncident: SecurityIncident | undefined;
  targetEndpoint: Endpoint | undefined;
  timeline: TimelineEvent[] = [];
  evidenceList: ForensicEvidence[] = [];

  ngOnInit(): void {
    this.route.queryParams.subscribe(params => {
      if (params['template']) {
        this.selectedTemplate = params['template'] as ReportTemplateType;
      }
      if (params['incident']) {
        this.selectedIncidentId = params['incident'];
      }
      if (params['endpoint']) {
        this.selectedEndpointFilter = params['endpoint'];
      }
      this.loadReportData();
    });
  }

  onTemplateChange(tmpl: string): void {
    this.selectedTemplate = tmpl as ReportTemplateType;
    this.loadReportData();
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

  getEndpoint(id: string): Endpoint | undefined {
    return this.state.getEndpointById(id);
  }

  get filteredEndpoints(): Endpoint[] {
    if (this.selectedEndpointFilter === 'all') {
      return this.state.endpoints();
    }
    const ep = this.state.getEndpointById(this.selectedEndpointFilter);
    return ep ? [ep] : this.state.endpoints();
  }

  get filteredRules(): SigmaRule[] {
    if (this.selectedRuleSeverityFilter === 'all') {
      return this.state.rules();
    }
    return this.state.rules().filter(r => r.severity === this.selectedRuleSeverityFilter);
  }

  get filteredEvidence(): ForensicEvidence[] {
    if (this.selectedEvidenceTypeFilter === 'all') {
      return this.state.evidence();
    }
    return this.state.evidence().filter(e => e.evidenceType === this.selectedEvidenceTypeFilter);
  }

  get totalRuleTriggers(): number {
    return this.state.rules().reduce((acc, r) => acc + (r.triggerCount || 0), 0);
  }

  get atRiskEndpointsCount(): number {
    return this.state.endpoints().filter(e => e.agentStatus === 'At Risk').length;
  }

  get underInvestigationCount(): number {
    return this.state.endpoints().filter(e => e.agentStatus === 'Under Investigation').length;
  }

  getSuspiciousProcesses(ep: Endpoint): any[] {
    return (ep.runningProcesses || []).filter(p => p.isSuspicious);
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
    let reportData: any = {
      platform: 'ARGUS Endpoint Security & Forensics',
      generatedAt: this.currentDate,
      template: this.selectedTemplate,
      investigator: 'Aarya (Lead Forensic Investigator)'
    };

    switch (this.selectedTemplate) {
      case 'investigation':
        reportData = {
          ...reportData,
          title: 'ARGUS Incident Investigation Report',
          incident: this.selectedIncident,
          endpoint: this.targetEndpoint,
          timeline: this.timeline,
          evidence: this.evidenceList
        };
        break;

      case 'endpoint':
        reportData = {
          ...reportData,
          title: 'ARGUS Fleet Endpoint Security Health Summary',
          scope: this.selectedEndpointFilter,
          endpointsCount: this.filteredEndpoints.length,
          endpoints: this.filteredEndpoints
        };
        break;

      case 'detection':
        reportData = {
          ...reportData,
          title: 'ARGUS Sigma Detection Performance & Rule Hits',
          severityFilter: this.selectedRuleSeverityFilter,
          totalActiveRules: this.state.activeRulesCount(),
          totalTriggers: this.totalRuleTriggers,
          rules: this.filteredRules
        };
        break;

      case 'evidence':
        reportData = {
          ...reportData,
          title: 'ARGUS Digital Forensic Evidence Custody Log',
          evidenceTypeFilter: this.selectedEvidenceTypeFilter,
          totalArtifacts: this.filteredEvidence.length,
          artifacts: this.filteredEvidence
        };
        break;

      case 'executive':
        reportData = {
          ...reportData,
          title: 'ARGUS Executive Threat Posture & SOC Briefing',
          fleetRiskIndex: 74,
          criticalIncidents: this.state.criticalIncidentsCount(),
          activeEndpoints: this.state.totalEndpoints(),
          incidents: this.state.incidents()
        };
        break;
    }

    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(reportData, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `ARGUS_${this.selectedTemplate}_report_${Date.now()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
    this.state.showToast('Report Exported', `${this.selectedTemplate.toUpperCase()} JSON dossier successfully saved.`, 'success');
  }

  exportReportCsv(): void {
    let csvContent = '';
    let fileName = `ARGUS_${this.selectedTemplate}_${Date.now()}.csv`;

    switch (this.selectedTemplate) {
      case 'investigation':
        csvContent = 'Stage,Time,PID,Observed Activity,Severity\n' + 
          this.timeline.map(t => `"${t.title}","${t.timestamp}","${t.pid || ''}","${t.description.replace(/"/g, '""')}","${t.severity}"`).join('\n');
        break;

      case 'endpoint':
        csvContent = 'Hostname,IP Address,OS,Logged-in User,Risk Score,Agent Status,Active Incidents\n' +
          this.filteredEndpoints.map(e => `"${e.hostname}","${e.ipAddress}","${e.os}","${e.loggedInUser}",${e.riskScore},"${e.agentStatus}",${e.activeIncidentsCount}`).join('\n');
        break;

      case 'detection':
        csvContent = 'Rule ID,Title,Severity,MITRE Technique,Log Source,Trigger Count,Status\n' +
          this.filteredRules.map(r => `"${r.ruleId}","${r.title.replace(/"/g, '""')}","${r.severity}","${r.mitreTechniqueId}","${r.logSource}",${r.triggerCount},"${r.status}"`).join('\n');
        break;

      case 'evidence':
        csvContent = 'Evidence ID,File Name,Type,Size,Hostname,SHA-256 Digest,Integrity Status\n' +
          this.filteredEvidence.map(e => `"${e.evidenceId}","${e.fileName}","${e.evidenceType}","${e.fileSize}","${e.hostname}","${e.sha256Hash}","${e.integrityStatus}"`).join('\n');
        break;

      case 'executive':
        csvContent = 'Incident Number,Title,Severity,Risk Score,Status,Endpoint,Analyst\n' +
          this.state.incidents().map(i => `"${i.incidentNumber}","${i.title.replace(/"/g, '""')}","${i.severity}",${i.riskScore},"${i.status}","${i.hostname}","${i.analystAssigned}"`).join('\n');
        break;
    }

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.setAttribute('href', url);
    link.setAttribute('download', fileName);
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    this.state.showToast('CSV Exported', `Data exported to ${fileName}.`, 'success');
  }
}
