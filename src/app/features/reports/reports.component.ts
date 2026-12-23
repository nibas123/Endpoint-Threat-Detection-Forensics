import { Component, inject, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, RouterModule } from '@angular/router';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { TabsComponent, ArgusTabItem } from '../../shared/components/ui/tabs.component';
import { SeverityBadgeComponent } from '../../shared/components/ui/severity-badge.component';
import { StatusBadgeComponent } from '../../shared/components/ui/status-badge.component';
import { SecurityIncident, TimelineEvent, ForensicEvidence, Endpoint, SigmaRule } from '../../core/models/security.models';
import { formatLocalTimestamp } from '../../shared/utils/formatters';

export type ReportTemplateType = 'investigation' | 'endpoint' | 'detection' | 'evidence' | 'executive';

@Component({
  selector: 'app-reports',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule, IconComponent, TabsComponent, SeverityBadgeComponent, StatusBadgeComponent],
  template: `
    <div class="space-y-5 min-w-0 w-full">
      <!-- Header Bar (Hidden on Print) -->
      <div class="no-print flex flex-col md:flex-row md:items-end justify-between gap-3 pb-4 border-b border-line">
        <div>
          <h1 class="text-[22px] font-semibold text-ink-primary tracking-tight leading-tight">
            Reports
          </h1>
          <p class="text-[13px] text-ink-secondary mt-1">
            Forensic investigation dossiers, fleet posture audits, and Sigma rule effectiveness summaries.
          </p>
        </div>

        <div class="flex flex-wrap items-center gap-2">
          <button
            type="button"
            (click)="printReport()"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors">
            <app-icon name="printer" [size]="13"></app-icon>
            <span>Print / Save PDF</span>
          </button>
          <button
            type="button"
            (click)="exportReportJson()"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-surface hover:bg-surface-hover border border-line text-ink-primary text-xs font-medium transition-colors">
            <app-icon name="download" [size]="13" classNames="text-ink-secondary"></app-icon>
            <span>Export JSON</span>
          </button>
          <button
            type="button"
            (click)="exportReportCsv()"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-surface hover:bg-surface-hover border border-line text-ink-primary text-xs font-medium transition-colors">
            <app-icon name="file-text" [size]="13" classNames="text-ink-secondary"></app-icon>
            <span>Export CSV</span>
          </button>
        </div>
      </div>

      <!-- Compact Template Tabs (Hidden on Print) -->
      <div class="no-print space-y-3">
        <app-tabs
          [tabs]="reportTabs"
          [activeTab]="selectedTemplate"
          (tabChange)="onTemplateChange($event)">
        </app-tabs>

        <!-- Dynamic Filter Controls -->
        <div class="argus-panel p-2.5 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div class="flex flex-wrap items-center gap-2 min-w-0 w-full sm:w-auto">
            <ng-container *ngIf="selectedTemplate === 'investigation'">
              <span class="text-ink-secondary pl-1">Target Case:</span>
              <select
                [ngModel]="selectedIncidentId"
                (ngModelChange)="onIncidentSelect($event)"
                aria-label="Target incident case"
                class="argus-input px-2.5 py-1.5 text-xs font-mono cursor-pointer w-full sm:w-auto sm:max-w-md max-w-full">
                <option *ngFor="let inc of state.incidents()" [value]="inc.id">
                  {{ inc.incidentNumber }} &ndash; {{ inc.title }}
                </option>
              </select>
            </ng-container>

            <ng-container *ngIf="selectedTemplate === 'endpoint'">
              <span class="text-ink-secondary pl-1">Scope:</span>
              <select
                [(ngModel)]="selectedEndpointFilter"
                aria-label="Endpoint scope"
                class="argus-input px-2.5 py-1.5 text-xs font-mono cursor-pointer">
                <option value="all">All Fleet Endpoints ({{ state.endpoints().length }})</option>
                <option *ngFor="let ep of state.endpoints()" [value]="ep.id">
                  {{ ep.hostname }} ({{ ep.ipAddress }})
                </option>
              </select>
            </ng-container>

            <ng-container *ngIf="selectedTemplate === 'detection'">
              <span class="text-ink-secondary pl-1">Severity Filter:</span>
              <select
                [(ngModel)]="selectedRuleSeverityFilter"
                aria-label="Rule severity filter"
                class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
                <option value="all">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </ng-container>

            <ng-container *ngIf="selectedTemplate === 'evidence'">
              <span class="text-ink-secondary pl-1">Artifact Category:</span>
              <select
                [(ngModel)]="selectedEvidenceTypeFilter"
                aria-label="Evidence category filter"
                class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
                <option value="all">All Artifact Types</option>
                <option value="Suspicious Executables">Suspicious Executables (.exe)</option>
                <option value="Windows Event Logs">Windows Event Logs (.evtx)</option>
                <option value="Process Information">Memory Dumps (.dmp)</option>
                <option value="Registry Information">Registry Hives (.reg)</option>
              </select>
            </ng-container>

            <ng-container *ngIf="selectedTemplate === 'executive'">
              <span class="text-ink-secondary pl-1">Audience: CISO &amp; Academic Evaluation Committee</span>
            </ng-container>
          </div>

          <div class="text-[11px] font-mono text-ink-secondary pr-1">
            {{ currentDate }} &middot; Lead: Aarya
          </div>
        </div>
      </div>

      <!-- ===================================================================== -->
      <!-- PRINTABLE REPORT DOCUMENT                                             -->
      <!-- ===================================================================== -->
      <article class="printable-card argus-panel p-4 sm:p-8 space-y-7 max-w-5xl mx-auto w-full min-w-0 overflow-hidden">

        <!-- TEMPLATE 1: INCIDENT INVESTIGATION REPORT -->
        <ng-container *ngIf="selectedTemplate === 'investigation'">
          <header class="border-b-2 border-accent pb-5 flex flex-col sm:flex-row sm:items-start justify-between gap-4">
            <div>
              <div class="flex items-center gap-2">
                <span class="font-mono text-base font-bold tracking-wider text-ink-primary">ARGUS</span>
                <span class="px-2 py-0.5 rounded text-[10.5px] font-medium bg-accent-soft border border-accent-border text-accent-text">
                  Incident Investigation Report
                </span>
              </div>
              <p class="text-xs text-ink-secondary mt-1">
                Endpoint Threat Detection, Sigma Rule Correlation, and Forensic Timeline Reconstruction
              </p>
            </div>
            <div class="text-left sm:text-right font-mono text-[11px] text-ink-secondary space-y-0.5">
              <div>Case Ref: <strong class="text-ink-primary">{{ selectedIncident?.incidentNumber }}</strong></div>
              <div>Classification: <strong style="color: var(--sev-critical-text);">CONFIDENTIAL / IR</strong></div>
              <div>{{ currentDate }}</div>
            </div>
          </header>

          <section class="space-y-3">
            <h2 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary border-b border-line pb-1.5">
              Incident Summary
            </h2>
            <div class="argus-panel-secondary p-3.5 grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div>
                <div class="text-[11px] text-ink-secondary">Incident ID</div>
                <div class="font-mono font-semibold text-accent-text mt-0.5">{{ selectedIncident?.incidentNumber }}</div>
              </div>
              <div>
                <div class="text-[11px] text-ink-secondary">Risk Score</div>
                <div class="font-mono font-semibold mt-0.5" style="color: var(--sev-critical-text);">
                  {{ selectedIncident?.riskScore }}/100 ({{ selectedIncident?.severity }})
                </div>
              </div>
              <div>
                <div class="text-[11px] text-ink-secondary">Status</div>
                <div class="font-semibold text-ink-primary mt-0.5">{{ selectedIncident?.status }}</div>
              </div>
              <div>
                <div class="text-[11px] text-ink-secondary">Analyst</div>
                <div class="font-medium text-ink-primary mt-0.5">{{ selectedIncident?.analystAssigned || 'Aarya' }}</div>
              </div>
            </div>
            <p class="text-xs text-ink-primary leading-relaxed">
              <strong>Title:</strong> {{ selectedIncident?.title }}
            </p>
            <p class="text-xs text-ink-secondary leading-relaxed">
              {{ selectedIncident?.description }}
            </p>
            <div class="p-3 rounded bg-surface-secondary border border-line text-xs">
              <strong class="text-ink-primary">Root Cause Hypothesis:</strong>
              <span class="text-ink-secondary ml-1">{{ selectedIncident?.rootCauseHypothesis || 'Correlated multi-stage endpoint intrusion chain.' }}</span>
            </div>
          </section>

          <section class="space-y-3">
            <h2 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary border-b border-line pb-1.5">
              Affected Host Profile
            </h2>
            <div class="argus-panel-secondary p-3.5 grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs font-mono">
              <div>
                <span class="text-[10.5px] font-sans text-ink-secondary block">Hostname</span>
                <strong class="text-ink-primary">{{ targetEndpoint?.hostname || selectedIncident?.hostname }}</strong>
              </div>
              <div>
                <span class="text-[10.5px] font-sans text-ink-secondary block">IP Address</span>
                <span class="text-ink-primary">{{ targetEndpoint?.ipAddress || '10.0.4.15' }}</span>
              </div>
              <div>
                <span class="text-[10.5px] font-sans text-ink-secondary block">Operating System</span>
                <span class="text-ink-primary font-sans">{{ targetEndpoint?.os || 'Windows 11 Pro' }}</span>
              </div>
              <div>
                <span class="text-[10.5px] font-sans text-ink-secondary block">Active User</span>
                <span class="text-ink-primary">{{ targetEndpoint?.loggedInUser || 'corp\\j.miller' }}</span>
              </div>
              <div>
                <span class="text-[10.5px] font-sans text-ink-secondary block">Sensor Version</span>
                <span class="text-ink-primary">{{ targetEndpoint?.systemInfo?.sysmonVersion || 'Sysmon v15.11' }}</span>
              </div>
              <div>
                <span class="text-[10.5px] font-sans text-ink-secondary block">Agent Status</span>
                <app-status-badge [status]="targetEndpoint?.agentStatus || 'At Risk'"></app-status-badge>
              </div>
            </div>
          </section>

          <section class="space-y-2.5">
            <h2 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary border-b border-line pb-1.5">
              Triggered Sigma Detection Rules ({{ selectedIncident?.correlatedRuleIds?.length || 0 }})
            </h2>
            <div class="divide-y divide-line-subtle border border-line rounded-md">
              <div *ngFor="let ruleId of selectedIncident?.correlatedRuleIds" class="p-3 text-xs">
                <div class="flex items-center justify-between gap-2 mb-0.5">
                  <span class="font-mono font-semibold text-accent-text">{{ ruleId }} &middot; {{ getRuleTitle(ruleId) }}</span>
                  <app-severity-badge [severity]="getRuleSeverity(ruleId)"></app-severity-badge>
                </div>
                <p class="text-ink-secondary text-[11.5px]">{{ getRuleDescription(ruleId) }}</p>
              </div>
            </div>
          </section>

          <section class="space-y-2.5">
            <h2 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary border-b border-line pb-1.5">
              Forensic Timeline Reconstruction ({{ timeline.length }} Events)
            </h2>
            <div class="argus-table-wrap overflow-x-auto">
              <table class="w-full text-left border-collapse">
                <thead>
                  <tr>
                    <th class="argus-th">Timestamp</th>
                    <th class="argus-th">Stage</th>
                    <th class="argus-th">PID</th>
                    <th class="argus-th">Observed Activity</th>
                    <th class="argus-th text-right">Severity</th>
                  </tr>
                </thead>
                <tbody>
                  <tr *ngFor="let t of timeline" class="argus-tr">
                    <td class="argus-td font-mono text-[11px] text-accent-text whitespace-nowrap">{{ t.timestamp }}</td>
                    <td class="argus-td text-xs font-medium text-ink-primary whitespace-nowrap">{{ t.title }}</td>
                    <td class="argus-td font-mono text-xs text-ink-secondary">{{ t.pid || 'N/A' }}</td>
                    <td class="argus-td font-mono text-[11px] text-ink-secondary max-w-[180px] sm:max-w-sm truncate">{{ t.description }}</td>
                    <td class="argus-td text-right"><app-severity-badge [severity]="t.severity"></app-severity-badge></td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          <section class="space-y-2.5">
            <h2 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary border-b border-line pb-1.5">
              Forensic Artifacts ({{ evidenceList.length }} Seized Records)
            </h2>
            <div class="space-y-2">
              <div *ngFor="let ev of evidenceList" class="p-3 rounded border border-line bg-surface-secondary text-xs font-mono">
                <div class="flex flex-wrap items-center justify-between gap-2 mb-1">
                  <span class="font-semibold text-ink-primary break-words">{{ ev.evidenceId }} &ndash; {{ ev.fileName }}</span>
                  <app-status-badge [status]="ev.integrityStatus"></app-status-badge>
                </div>
                <div class="text-[11px] text-ink-secondary break-all">{{ ev.filePath }} &middot; {{ ev.fileSize }}</div>
                <div class="text-[11px] text-accent-text break-all mt-1">SHA-512: {{ ev.sha512Hash }}</div>
              </div>
            </div>
          </section>
        </ng-container>

        <!-- TEMPLATE 2: FLEET ENDPOINT HEALTH SUMMARY -->
        <ng-container *ngIf="selectedTemplate === 'endpoint'">
          <header class="border-b-2 border-accent pb-5 flex flex-col sm:flex-row sm:items-start justify-between gap-4">
            <div>
              <div class="flex items-center gap-2">
                <span class="font-mono text-base font-bold tracking-wider text-ink-primary">ARGUS</span>
                <span class="px-2 py-0.5 rounded text-[10.5px] font-medium bg-accent-soft border border-accent-border text-accent-text">
                  Fleet Endpoint Health Summary
                </span>
              </div>
              <p class="text-xs text-ink-secondary mt-1">Monitored Windows fleet inventory, sensor coverage, and risk posture</p>
            </div>
            <div class="text-left sm:text-right font-mono text-[11px] text-ink-secondary space-y-0.5">
              <div>Scope: <strong class="text-ink-primary">{{ selectedEndpointFilter === 'all' ? 'All Fleet Hosts' : getEndpoint(selectedEndpointFilter)?.hostname }}</strong></div>
              <div>{{ currentDate }}</div>
            </div>
          </header>

          <div class="argus-panel-secondary p-4 grid grid-cols-2 sm:grid-cols-5 gap-3 text-center">
            <div>
              <div class="text-[11px] text-ink-secondary">Total Endpoints</div>
              <div class="text-lg font-semibold font-mono text-ink-primary">{{ state.endpoints().length }}</div>
            </div>
            <div>
              <div class="text-[11px] text-ink-secondary">Online</div>
              <div class="text-lg font-semibold font-mono" style="color: var(--sev-healthy-text);">{{ state.onlineEndpoints() }}</div>
            </div>
            <div>
              <div class="text-[11px] text-ink-secondary">At Risk</div>
              <div class="text-lg font-semibold font-mono" style="color: var(--sev-critical-text);">{{ atRiskEndpointsCount }}</div>
            </div>
            <div>
              <div class="text-[11px] text-ink-secondary">Under Investigation</div>
              <div class="text-lg font-semibold font-mono" style="color: var(--sev-medium-text);">{{ underInvestigationCount }}</div>
            </div>
            <div>
              <div class="text-[11px] text-ink-secondary">Sysmon Coverage</div>
              <div class="text-lg font-semibold font-mono text-accent-text">100%</div>
            </div>
          </div>

          <div class="argus-table-wrap overflow-x-auto">
            <table class="w-full text-left border-collapse">
              <thead>
                <tr>
                  <th class="argus-th">Hostname</th>
                  <th class="argus-th">IP Address</th>
                  <th class="argus-th">Operating System</th>
                  <th class="argus-th">Active User</th>
                  <th class="argus-th text-center">CPU / RAM</th>
                  <th class="argus-th text-center">Risk</th>
                  <th class="argus-th text-right">Status</th>
                </tr>
              </thead>
              <tbody>
                <tr *ngFor="let ep of filteredEndpoints" class="argus-tr">
                  <td class="argus-td font-mono text-xs font-semibold text-ink-primary">
                    {{ ep.hostname }}
                    <span *ngIf="ep.isIsolated" class="ml-1 text-[10px] font-mono" style="color: var(--sev-critical-text);">[ISOLATED]</span>
                  </td>
                  <td class="argus-td font-mono text-xs text-ink-secondary">{{ ep.ipAddress }}</td>
                  <td class="argus-td text-xs text-ink-secondary">{{ ep.os }}</td>
                  <td class="argus-td font-mono text-[11px] text-ink-secondary">{{ ep.loggedInUser }}</td>
                  <td class="argus-td font-mono text-xs text-center text-ink-secondary">{{ ep.cpuUsage }}% / {{ ep.ramUsage }}%</td>
                  <td class="argus-td font-mono text-xs text-center font-semibold">{{ ep.riskScore }}/100</td>
                  <td class="argus-td text-right"><app-status-badge [status]="ep.agentStatus"></app-status-badge></td>
                </tr>
              </tbody>
            </table>
          </div>
        </ng-container>

        <!-- TEMPLATE 3: SIGMA DETECTION PERFORMANCE REPORT -->
        <ng-container *ngIf="selectedTemplate === 'detection'">
          <header class="border-b-2 border-accent pb-5 flex flex-col sm:flex-row sm:items-start justify-between gap-4">
            <div>
              <div class="flex items-center gap-2">
                <span class="font-mono text-base font-bold tracking-wider text-ink-primary">ARGUS</span>
                <span class="px-2 py-0.5 rounded text-[10.5px] font-medium bg-accent-soft border border-accent-border text-accent-text">
                  Sigma Detection Performance Report
                </span>
              </div>
              <p class="text-xs text-ink-secondary mt-1">Sigma rule triggers, MITRE ATT&amp;CK coverage, and telemetry log sources</p>
            </div>
            <div class="text-left sm:text-right font-mono text-[11px] text-ink-secondary space-y-0.5">
              <div>Active Rules: <strong class="text-ink-primary">{{ state.activeRulesCount() }}</strong></div>
              <div>{{ currentDate }}</div>
            </div>
          </header>

          <div class="argus-panel-secondary p-4 grid grid-cols-2 sm:grid-cols-4 gap-3 text-center">
            <div>
              <div class="text-[11px] text-ink-secondary">Total Rules</div>
              <div class="text-lg font-semibold font-mono text-ink-primary">{{ state.rules().length }}</div>
            </div>
            <div>
              <div class="text-[11px] text-ink-secondary">Active</div>
              <div class="text-lg font-semibold font-mono" style="color: var(--sev-healthy-text);">{{ state.activeRulesCount() }}</div>
            </div>
            <div>
              <div class="text-[11px] text-ink-secondary">Total Triggers</div>
              <div class="text-lg font-semibold font-mono text-accent-text">{{ totalRuleTriggers }}</div>
            </div>
            <div>
              <div class="text-[11px] text-ink-secondary">Telemetry Mode</div>
              <div class="text-xs font-mono font-semibold text-ink-primary mt-1">Live Sysmon</div>
            </div>
          </div>

          <div class="argus-table-wrap overflow-x-auto">
            <table class="w-full text-left border-collapse">
              <thead>
                <tr>
                  <th class="argus-th">Rule ID</th>
                  <th class="argus-th">Rule Title</th>
                  <th class="argus-th">MITRE Technique</th>
                  <th class="argus-th">Log Source</th>
                  <th class="argus-th text-center">Hits</th>
                  <th class="argus-th text-right">Severity</th>
                </tr>
              </thead>
              <tbody>
                <tr *ngFor="let r of filteredRules" class="argus-tr">
                  <td class="argus-td font-mono text-xs font-semibold text-accent-text">{{ r.ruleId }}</td>
                  <td class="argus-td text-xs font-medium text-ink-primary">{{ r.title }}</td>
                  <td class="argus-td font-mono text-xs text-ink-secondary">{{ r.mitreTechniqueId }} ({{ r.mitreTactic }})</td>
                  <td class="argus-td font-mono text-[11px] text-ink-secondary">{{ r.logSource }}</td>
                  <td class="argus-td font-mono text-xs text-center font-semibold">{{ r.triggerCount }}</td>
                  <td class="argus-td text-right"><app-severity-badge [severity]="r.severity"></app-severity-badge></td>
                </tr>
              </tbody>
            </table>
          </div>
        </ng-container>

        <!-- TEMPLATE 4: DIGITAL FORENSIC EVIDENCE CUSTODY LOG -->
        <ng-container *ngIf="selectedTemplate === 'evidence'">
          <header class="border-b-2 border-accent pb-5 flex flex-col sm:flex-row sm:items-start justify-between gap-4">
            <div>
              <div class="flex items-center gap-2">
                <span class="font-mono text-base font-bold tracking-wider text-ink-primary">ARGUS</span>
                <span class="px-2 py-0.5 rounded text-[10.5px] font-medium bg-accent-soft border border-accent-border text-accent-text">
                  Digital Forensic Evidence Custody Log
                </span>
              </div>
              <p class="text-xs text-ink-secondary mt-1">Digital evidence custody ledger and SHA-512 integrity verification records</p>
            </div>
            <div class="text-left sm:text-right font-mono text-[11px] text-ink-secondary space-y-0.5">
              <div>Artifacts: <strong class="text-ink-primary">{{ filteredEvidence.length }}</strong></div>
              <div>{{ currentDate }}</div>
            </div>
          </header>

          <div class="space-y-3">
            <div *ngFor="let ev of filteredEvidence" class="p-4 rounded border border-line bg-surface-secondary text-xs space-y-2">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="flex items-center gap-2">
                  <span class="font-mono font-semibold text-accent-text">{{ ev.evidenceId }}</span>
                  <span class="font-semibold text-ink-primary">{{ ev.fileName }}</span>
                  <span class="px-1.5 py-0.5 rounded text-[10.5px] bg-surface border border-line text-ink-secondary">{{ ev.evidenceType }}</span>
                </div>
                <app-status-badge [status]="ev.integrityStatus"></app-status-badge>
              </div>
              <div class="grid grid-cols-2 sm:grid-cols-3 gap-2 font-mono text-[11px] text-ink-secondary">
                <div>Host: <span class="text-ink-primary">{{ ev.hostname }}</span></div>
                <div>Size: <span class="text-ink-primary">{{ ev.fileSize }}</span></div>
                <div>Collected: <span class="text-ink-primary">{{ ev.collectionTimestamp }}</span></div>
              </div>
              <div class="font-mono text-[11px] text-ink-secondary break-all">Path: {{ ev.filePath }}</div>
              <div class="font-mono text-[11px] text-accent-text break-all">SHA-512: {{ ev.sha512Hash }}</div>
            </div>
          </div>
        </ng-container>

        <!-- TEMPLATE 5: EXECUTIVE THREAT BRIEFING -->
        <ng-container *ngIf="selectedTemplate === 'executive'">
          <header class="border-b-2 border-accent pb-5 flex flex-col sm:flex-row sm:items-start justify-between gap-4">
            <div>
              <div class="flex items-center gap-2">
                <span class="font-mono text-base font-bold tracking-wider text-ink-primary">ARGUS</span>
                <span class="px-2 py-0.5 rounded text-[10.5px] font-medium bg-accent-soft border border-accent-border text-accent-text">
                  Executive Threat Briefing
                </span>
              </div>
              <p class="text-xs text-ink-secondary mt-1">Security posture summary, active threat campaigns, and hardening priorities</p>
            </div>
            <div class="text-left sm:text-right font-mono text-[11px] text-ink-secondary space-y-0.5">
              <div>Audience: <strong class="text-ink-primary">CISO &amp; Review Committee</strong></div>
              <div>{{ currentDate }}</div>
            </div>
          </header>

          <div class="argus-panel-secondary p-4 grid grid-cols-2 sm:grid-cols-4 gap-3 text-center">
            <div>
              <div class="text-[11px] text-ink-secondary">Monitored Hosts</div>
              <div class="text-xl font-semibold font-mono text-ink-primary">{{ state.totalEndpoints() }}</div>
            </div>
            <div>
              <div class="text-[11px] text-ink-secondary">Critical Incidents</div>
              <div class="text-xl font-semibold font-mono" style="color: var(--sev-critical-text);">{{ state.criticalIncidentsCount() }}</div>
            </div>
            <div>
              <div class="text-[11px] text-ink-secondary">Active Sigma Rules</div>
              <div class="text-xl font-semibold font-mono text-accent-text">{{ state.activeRulesCount() }}</div>
            </div>
            <div>
              <div class="text-[11px] text-ink-secondary">Evidence Items</div>
              <div class="text-xl font-semibold font-mono" style="color: var(--sev-healthy-text);">{{ state.evidence().length }}</div>
            </div>
          </div>

          <section class="space-y-2.5">
            <h2 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary border-b border-line pb-1.5">
              Observed Intrusion Campaigns
            </h2>
            <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div *ngFor="let inc of state.incidents()" class="p-3.5 rounded border border-line bg-surface-secondary text-xs space-y-1.5">
                <div class="flex items-center justify-between gap-2">
                  <span class="font-mono font-semibold text-accent-text">{{ inc.incidentNumber }}</span>
                  <app-severity-badge [severity]="inc.severity"></app-severity-badge>
                </div>
                <div class="font-semibold text-ink-primary">{{ inc.title }}</div>
                <p class="text-[11.5px] text-ink-secondary leading-relaxed">{{ inc.description }}</p>
              </div>
            </div>
          </section>

          <section class="space-y-2">
            <h2 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary border-b border-line pb-1.5">
              Recommended Hardening Actions
            </h2>
            <ul class="space-y-1.5 text-xs text-ink-secondary list-disc pl-5">
              <li>Enable LSA Protection (RunAsPPL) and Credential Guard on administrative servers to mitigate LSASS memory dumping.</li>
              <li>Enforce PowerShell Constrained Language Mode via AppLocker/WDAC on standard Windows 11 endpoints.</li>
              <li>Expand Sysmon Event 8 and Event 10 monitoring across developer workstations to detect cross-process memory injection early.</li>
            </ul>
          </section>
        </ng-container>

        <!-- Sign-off Footer -->
        <footer class="pt-5 border-t border-line flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs font-mono text-ink-secondary">
          <div>
            <div>Lead Investigator: <strong class="text-ink-primary">Aarya</strong></div>
            <div class="text-[11px]">ARGUS Endpoint Security &amp; Forensics</div>
          </div>
          <div class="sm:text-right">
            <div class="text-ink-primary font-semibold">Official DFIR Case Dossier</div>
            <div class="text-[11px]">Generated {{ currentDate }}</div>
          </div>
        </footer>
      </article>
    </div>
  `
})
export class ReportsComponent implements OnInit {
  route = inject(ActivatedRoute);
  state = inject(SecurityStateService);

  reportTabs: ArgusTabItem[] = [
    { id: 'investigation', label: 'Incident Investigation', icon: 'git-branch' },
    { id: 'endpoint', label: 'Fleet Endpoint Health', icon: 'monitor' },
    { id: 'detection', label: 'Sigma Detection Performance', icon: 'file-code' },
    { id: 'evidence', label: 'Evidence Custody Log', icon: 'database' },
    { id: 'executive', label: 'Executive Briefing', icon: 'shield' }
  ];

  selectedTemplate: ReportTemplateType = 'investigation';
  selectedIncidentId = 'inc-001';
  selectedEndpointFilter = 'all';
  selectedRuleSeverityFilter = 'all';
  selectedEvidenceTypeFilter = 'all';

  currentDate = formatLocalTimestamp(new Date().toISOString());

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
    void this.state.saveThreatReport({
      reportType: this.selectedTemplate,
      caseRef: this.selectedIncident?.incidentNumber || 'FLEET',
      title: `ARGUS ${this.selectedTemplate.toUpperCase()} Report`,
      scope: this.selectedTemplate === 'investigation' ? (this.selectedIncident?.hostname || 'Incident') : 'Fleet',
      generatedBy: 'Aarya (Lead Forensic Investigator)',
      data: { template: this.selectedTemplate, generatedAt: this.currentDate }
    });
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
          title: 'ARGUS Fleet Endpoint Health Summary',
          scope: this.selectedEndpointFilter,
          endpointsCount: this.filteredEndpoints.length,
          endpoints: this.filteredEndpoints
        };
        break;
      case 'detection':
        reportData = {
          ...reportData,
          title: 'ARGUS Sigma Detection Performance Report',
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
          title: 'ARGUS Executive Threat Briefing',
          criticalIncidents: this.state.criticalIncidentsCount(),
          activeEndpoints: this.state.totalEndpoints(),
          incidents: this.state.incidents()
        };
        break;
    }

    void this.state.saveThreatReport({
      reportType: this.selectedTemplate,
      caseRef: this.selectedIncident?.incidentNumber || 'FLEET',
      title: reportData.title || `ARGUS ${this.selectedTemplate} Report`,
      scope: this.selectedEndpointFilter,
      generatedBy: 'Aarya (Lead Forensic Investigator)',
      data: reportData
    });

    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(reportData, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `ARGUS_${this.selectedTemplate}_report_${Date.now()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
    this.state.showToast('Report Exported', `${this.selectedTemplate.toUpperCase()} JSON dossier saved.`, 'success');
  }

  exportReportCsv(): void {
    let csvContent = '';
    const fileName = `ARGUS_${this.selectedTemplate}_${Date.now()}.csv`;

    switch (this.selectedTemplate) {
      case 'investigation':
        csvContent =
          'Stage,Time,PID,Observed Activity,Severity\n' +
          this.timeline
            .map(t => `"${t.title}","${t.timestamp}","${t.pid || ''}","${t.description.replace(/"/g, '""')}","${t.severity}"`)
            .join('\n');
        break;
      case 'endpoint':
        csvContent =
          'Hostname,IP Address,OS,Logged-in User,Risk Score,Agent Status,Active Incidents\n' +
          this.filteredEndpoints
            .map(e => `"${e.hostname}","${e.ipAddress}","${e.os}","${e.loggedInUser}",${e.riskScore},"${e.agentStatus}",${e.activeIncidentsCount}`)
            .join('\n');
        break;
      case 'detection':
        csvContent =
          'Rule ID,Title,Severity,MITRE Technique,Log Source,Trigger Count,Status\n' +
          this.filteredRules
            .map(r => `"${r.ruleId}","${r.title.replace(/"/g, '""')}","${r.severity}","${r.mitreTechniqueId}","${r.logSource}",${r.triggerCount},"${r.status}"`)
            .join('\n');
        break;
      case 'evidence':
        csvContent =
          'Evidence ID,File Name,Type,Size,Hostname,SHA-512 Digest,Integrity Status\n' +
          this.filteredEvidence
            .map(e => `"${e.evidenceId}","${e.fileName}","${e.evidenceType}","${e.fileSize}","${e.hostname}","${e.sha512Hash}","${e.integrityStatus}"`)
            .join('\n');
        break;
      case 'executive':
        csvContent =
          'Incident Number,Title,Severity,Risk Score,Status,Endpoint,Analyst\n' +
          this.state
            .incidents()
            .map(i => `"${i.incidentNumber}","${i.title.replace(/"/g, '""')}","${i.severity}",${i.riskScore},"${i.status}","${i.hostname}","${i.analystAssigned}"`)
            .join('\n');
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
    this.state.showToast('CSV Exported', `Exported to ${fileName}.`, 'success');
  }
}
