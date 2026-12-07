import { Component, inject, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ActivatedRoute, RouterModule } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { SeverityBadgeComponent } from '../../shared/components/ui/severity-badge.component';
import { StatusBadgeComponent } from '../../shared/components/ui/status-badge.component';
import { TabsComponent, ArgusTabItem } from '../../shared/components/ui/tabs.component';
import { TimelineItemComponent } from '../../shared/components/ui/timeline-item.component';
import { ProcessTreeNodeComponent } from '../../shared/components/ui/process-tree-node.component';
import { CodeViewerComponent } from '../../shared/components/ui/code-viewer.component';
import { EmptyStateComponent } from '../../shared/components/ui/empty-state.component';
import {
  SecurityIncident,
  TimelineEvent,
  ProcessNode,
  ForensicEvidence,
  SecurityEvent,
  IncidentStatus
} from '../../core/models/security.models';

@Component({
  selector: 'app-investigation-workspace',
  standalone: true,
  imports: [
    CommonModule,
    RouterModule,
    FormsModule,
    IconComponent,
    SeverityBadgeComponent,
    StatusBadgeComponent,
    TabsComponent,
    TimelineItemComponent,
    ProcessTreeNodeComponent,
    CodeViewerComponent,
    EmptyStateComponent
  ],
  template: `
    <div *ngIf="incident" class="space-y-5">
      <!-- Top Case Header -->
      <div class="flex flex-col lg:flex-row lg:items-start justify-between gap-4 pb-4 border-b border-line">
        <div class="flex items-start gap-3 min-w-0">
          <a
            routerLink="/incidents"
            title="Back to Incidents"
            aria-label="Back to Incidents"
            class="mt-0.5 min-w-[36px] min-h-[36px] inline-flex items-center justify-center rounded-md bg-surface hover:bg-surface-hover border border-line text-ink-secondary hover:text-ink-primary transition-colors shrink-0">
            <app-icon name="chevron-left" [size]="15"></app-icon>
          </a>

          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-mono text-xs font-semibold text-accent-text bg-accent-soft px-2 py-0.5 rounded border border-accent-border">
                {{ incident.incidentNumber }}
              </span>
              <app-severity-badge [severity]="incident.severity"></app-severity-badge>
              <app-status-badge [status]="incident.status"></app-status-badge>
              <span
                *ngIf="incident.isSimulated"
                class="font-mono text-[10.5px] px-1.5 py-0.5 rounded bg-surface-secondary border border-line text-ink-secondary">
                SIMULATED
              </span>
            </div>

            <h1 class="text-lg font-semibold text-ink-primary tracking-tight mt-1.5 leading-snug">
              {{ incident.title }}
            </h1>

            <div class="text-xs font-mono text-ink-secondary mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1">
              <a [routerLink]="['/endpoints', incident.endpointId]" class="text-accent-text hover:underline font-semibold">
                {{ incident.hostname }}
              </a>
              <span>&middot;</span>
              <span>Detected {{ incident.firstObserved }}</span>
              <span>&middot;</span>
              <span class="font-sans">Analyst: {{ incident.analystAssigned }}</span>
            </div>
          </div>
        </div>

        <!-- Case Actions -->
        <div class="flex flex-wrap items-center gap-2 shrink-0">
          <select
            [ngModel]="incident.status"
            (ngModelChange)="changeStatus($event)"
            aria-label="Investigation status"
            class="argus-input px-2.5 py-1.5 text-xs font-medium cursor-pointer">
            <option value="New">Status: New</option>
            <option value="Investigating">Status: Investigating</option>
            <option value="Contained">Status: Contained</option>
            <option value="Resolved">Status: Resolved</option>
            <option value="False Positive">Status: False Positive</option>
          </select>

          <a
            [routerLink]="['/reports']"
            [queryParams]="{ template: 'investigation', incident: incident.id }"
            class="inline-flex items-center gap-1.5 px-3 min-h-[36px] py-1.5 rounded-md bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors">
            <app-icon name="printer" [size]="13"></app-icon>
            <span>Generate Report</span>
          </a>
        </div>
      </div>

      <!-- Compact Case Posture Strip -->
      <div class="argus-panel grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x divide-line">
        <div class="px-4 py-2.5">
          <div class="text-[11px] text-ink-secondary">Risk Score</div>
          <div class="text-base font-semibold font-mono tabular-nums mt-0.5" style="color: var(--sev-critical-text);">
            {{ incident.riskScore }}<span class="text-xs text-ink-muted">/100</span>
          </div>
        </div>
        <div class="px-4 py-2.5">
          <div class="text-[11px] text-ink-secondary">Correlated Events</div>
          <div class="text-base font-semibold font-mono text-ink-primary tabular-nums mt-0.5">{{ incident.correlatedEventIds.length }}</div>
        </div>
        <div class="px-4 py-2.5">
          <div class="text-[11px] text-ink-secondary">Sigma Rules</div>
          <div class="text-base font-semibold font-mono text-accent-text tabular-nums mt-0.5">{{ incident.correlatedRuleIds.length }}</div>
        </div>
        <div class="px-4 py-2.5">
          <div class="text-[11px] text-ink-secondary">MITRE Techniques</div>
          <div class="text-base font-semibold font-mono text-ink-primary tabular-nums mt-0.5">{{ incident.mitreTechniques.length }}</div>
        </div>
        <div class="px-4 py-2.5">
          <div class="text-[11px] text-ink-secondary">Forensic Artifacts</div>
          <div class="text-base font-semibold font-mono tabular-nums mt-0.5" style="color: var(--sev-healthy-text);">{{ getAssociatedEvidence().length }}</div>
        </div>
        <div class="px-4 py-2.5">
          <div class="text-[11px] text-ink-secondary">Case Timeline</div>
          <div class="text-base font-semibold font-mono text-ink-primary tabular-nums mt-0.5">{{ timelineEvents.length }} steps</div>
        </div>
      </div>

      <!-- Investigation Tabs -->
      <app-tabs
        [tabs]="tabs"
        [activeTab]="activeTab"
        (tabChange)="activeTab = $event">
      </app-tabs>

      <!-- ==================== TAB 1: ATTACK TIMELINE ==================== -->
      <div *ngIf="activeTab === 'timeline'" class="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div class="lg:col-span-8 argus-panel p-5">
          <div class="flex items-center justify-between mb-4 pb-3 border-b border-line-subtle">
            <div>
              <h2 class="text-sm font-semibold text-ink-primary">Chronological Attack Timeline</h2>
              <p class="text-xs text-ink-secondary mt-0.5">Select any milestone to inspect correlated event details.</p>
            </div>
            <span class="text-[11px] font-mono text-ink-secondary">{{ timelineEvents.length }} milestones</span>
          </div>

          <div *ngIf="timelineEvents.length > 0">
            <app-timeline-item
              *ngFor="let item of timelineEvents; let last = last"
              [item]="item"
              [isLast]="last"
              [selected]="selectedTimelineEvent?.id === item.id"
              (select)="selectedTimelineEvent = $event">
            </app-timeline-item>
          </div>

          <app-empty-state
            *ngIf="timelineEvents.length === 0"
            icon="clock"
            title="No timeline events reconstructed">
          </app-empty-state>
        </div>

        <!-- Right Context Column: Selected Milestone & MITRE Summary -->
        <aside class="lg:col-span-4 space-y-4">
          <div class="argus-panel p-4 space-y-3">
            <h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">Milestone Detail</h3>
            <ng-container *ngIf="selectedTimelineEvent as sel; else selectPrompt">
              <div class="flex items-center justify-between gap-2">
                <span class="font-mono text-xs font-semibold text-accent-text">{{ sel.timestamp }}</span>
                <app-severity-badge [severity]="sel.severity"></app-severity-badge>
              </div>
              <div class="text-sm font-semibold text-ink-primary">{{ sel.title }}</div>
              <dl class="space-y-1.5 text-xs pt-2 border-t border-line-subtle">
                <div class="flex justify-between">
                  <dt class="text-ink-secondary">Phase</dt>
                  <dd class="font-medium text-ink-primary">{{ sel.phase }}</dd>
                </div>
                <div class="flex justify-between">
                  <dt class="text-ink-secondary">Endpoint</dt>
                  <dd class="font-mono text-ink-primary">{{ incident.hostname }}</dd>
                </div>
                <div class="flex justify-between">
                  <dt class="text-ink-secondary">Process</dt>
                  <dd class="font-mono text-ink-primary">{{ sel.processName || 'N/A' }} (PID {{ sel.pid || '—' }})</dd>
                </div>
                <div *ngIf="sel.mitreTechnique" class="flex justify-between">
                  <dt class="text-ink-secondary">MITRE ATT&amp;CK</dt>
                  <dd class="font-mono text-accent-text">{{ sel.mitreTechnique }}</dd>
                </div>
              </dl>
              <app-code-viewer [code]="sel.description" language="text" title="Telemetry Payload"></app-code-viewer>
            </ng-container>
            <ng-template #selectPrompt>
              <p class="text-xs text-ink-secondary leading-relaxed">
                Click any milestone on the chronological timeline to inspect process context, MITRE mapping, and command payload.
              </p>
            </ng-template>
          </div>

          <div class="argus-panel p-4 space-y-2.5">
            <h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">MITRE Techniques</h3>
            <div class="flex flex-wrap gap-1.5">
              <span
                *ngFor="let t of incident.mitreTechniques"
                class="px-2 py-1 rounded text-[11px] font-mono bg-surface-secondary border border-line text-ink-primary">
                <strong class="text-accent-text">{{ t.id }}</strong> &middot; {{ t.name }}
              </span>
            </div>
          </div>
        </aside>
      </div>

      <!-- ==================== TAB 2: PROCESS LINEAGE TREE ==================== -->
      <div *ngIf="activeTab === 'processTree'" class="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div class="lg:col-span-8 argus-panel p-5 space-y-4">
          <div class="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-line-subtle">
            <div>
              <h2 class="text-sm font-semibold text-ink-primary">Process Lineage Tree</h2>
              <p class="text-xs text-ink-secondary mt-0.5">Parent-child execution hierarchy on {{ incident.hostname }}.</p>
            </div>
            <div class="flex items-center gap-4 text-[11px] text-ink-secondary">
              <span class="inline-flex items-center gap-1.5">
                <span class="w-2 h-2 rounded-full" style="background-color: var(--sev-critical-dot);"></span>Suspicious
              </span>
              <span class="inline-flex items-center gap-1.5">
                <span class="w-2 h-2 rounded-full" style="background-color: var(--sev-info-dot);"></span>Benign
              </span>
            </div>
          </div>

          <div *ngIf="processTree; else noTree" class="overflow-x-auto">
            <app-process-tree-node
              [node]="processTree"
              [depth]="0"
              [selectedPid]="selectedProcessNode?.processId ?? null"
              (selectNode)="selectedProcessNode = $event">
            </app-process-tree-node>
          </div>

          <ng-template #noTree>
            <app-empty-state icon="git-branch" title="No process lineage captured for this incident"></app-empty-state>
          </ng-template>
        </div>

        <aside class="lg:col-span-4 argus-panel p-4 space-y-3 h-fit">
          <h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">Selected Process Node</h3>
          <ng-container *ngIf="selectedProcessNode as pn; else selectNodePrompt">
            <div class="flex items-center justify-between">
              <span class="font-mono text-sm font-semibold text-ink-primary">{{ pn.processName }}</span>
              <app-severity-badge *ngIf="pn.threatLevel" [severity]="pn.threatLevel"></app-severity-badge>
            </div>
            <dl class="space-y-1.5 text-xs pt-2 border-t border-line-subtle">
              <div class="flex justify-between">
                <dt class="text-ink-secondary">Process ID</dt>
                <dd class="font-mono text-ink-primary">{{ pn.processId }}</dd>
              </div>
              <div class="flex justify-between">
                <dt class="text-ink-secondary">Parent PID</dt>
                <dd class="font-mono text-ink-primary">{{ pn.parentProcessId }}</dd>
              </div>
              <div class="flex justify-between">
                <dt class="text-ink-secondary">Start Time</dt>
                <dd class="font-mono text-ink-primary">{{ pn.startTime }}</dd>
              </div>
            </dl>
            <app-code-viewer [code]="pn.imagePath" language="text" title="Image Path"></app-code-viewer>
            <app-code-viewer [code]="pn.commandLine" language="command" title="Command Line"></app-code-viewer>
          </ng-container>
          <ng-template #selectNodePrompt>
            <p class="text-xs text-ink-secondary leading-relaxed">
              Click any node in the execution tree to inspect its full binary image path and command line arguments.
            </p>
          </ng-template>
        </aside>
      </div>

      <!-- ==================== TAB 3: INCIDENT OVERVIEW ==================== -->
      <div *ngIf="activeTab === 'overview'" class="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div class="lg:col-span-2 space-y-5">
          <div class="argus-panel p-5 space-y-3">
            <h2 class="text-sm font-semibold text-ink-primary">Incident Summary &amp; Root Cause Hypothesis</h2>
            <p class="text-xs text-ink-secondary leading-relaxed">{{ incident.description }}</p>
            <div *ngIf="incident.rootCauseHypothesis" class="p-3 rounded-md bg-surface-secondary border border-line text-xs">
              <span class="font-semibold text-accent-text">Root Cause Hypothesis: </span>
              <span class="text-ink-primary">{{ incident.rootCauseHypothesis }}</span>
            </div>
          </div>

          <div class="argus-panel p-5 space-y-2.5">
            <h2 class="text-sm font-semibold text-ink-primary">Correlation Rationale</h2>
            <app-code-viewer [code]="incident.correlationReason" language="text" title="Automated Grouping Logic"></app-code-viewer>
          </div>
        </div>

        <div class="space-y-5">
          <div class="argus-panel p-4 space-y-3">
            <h3 class="text-sm font-semibold text-ink-primary">Triggered Sigma Rules</h3>
            <div class="divide-y divide-line-subtle">
              <a
                *ngFor="let ruleId of incident.correlatedRuleIds"
                [routerLink]="['/rules']"
                [queryParams]="{ tech: ruleId }"
                class="py-2 flex items-center justify-between gap-2 hover:text-accent-text transition-colors text-xs">
                <div class="min-w-0">
                  <div class="font-mono text-[11px] font-semibold text-accent-text">{{ ruleId }}</div>
                  <div class="text-ink-primary truncate">{{ getRuleTitle(ruleId) }}</div>
                </div>
                <app-icon name="external-link" [size]="12" classNames="text-ink-muted shrink-0"></app-icon>
              </a>
            </div>
          </div>

          <div class="argus-panel p-4 space-y-2.5">
            <h3 class="text-sm font-semibold text-ink-primary">MITRE ATT&amp;CK Techniques</h3>
            <div class="space-y-2">
              <div
                *ngFor="let t of incident.mitreTechniques"
                class="p-2.5 rounded bg-surface-secondary border border-line-subtle text-xs">
                <div class="flex items-center justify-between">
                  <span class="font-mono font-semibold text-accent-text">{{ t.id }}</span>
                  <span class="text-[10.5px] text-ink-secondary">{{ t.tactic }}</span>
                </div>
                <div class="font-medium text-ink-primary mt-0.5">{{ t.name }}</div>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- ==================== TAB 4: CORRELATED EVENTS ==================== -->
      <div *ngIf="activeTab === 'correlation'" class="space-y-5">
        <div class="argus-panel grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-line">
          <div class="p-4">
            <div class="text-[11px] text-ink-secondary">Correlation Host Pivot</div>
            <div class="font-mono text-sm font-semibold text-accent-text mt-1">{{ incident.hostname }}</div>
            <p class="text-[11px] text-ink-secondary mt-1">Shared authenticated Windows logon session context.</p>
          </div>
          <div class="p-4">
            <div class="text-[11px] text-ink-secondary">Observation Window</div>
            <div class="font-mono text-xs font-semibold text-ink-primary mt-1">{{ incident.firstObserved }} &rarr; {{ incident.lastObserved }}</div>
            <p class="text-[11px] text-ink-secondary mt-1">Events grouped within automated 300s temporal threshold.</p>
          </div>
          <div class="p-4">
            <div class="text-[11px] text-ink-secondary">Matched Rule Signatures</div>
            <div class="font-mono text-sm font-semibold text-ink-primary mt-1">{{ incident.correlatedRuleIds.length }} Sigma Rules</div>
            <p class="text-[11px] text-ink-secondary mt-1 truncate">{{ incident.correlationReason }}</p>
          </div>
        </div>

        <div class="argus-table-wrap">
          <div class="overflow-x-auto">
            <table class="w-full text-left border-collapse">
              <thead>
                <tr>
                  <th class="argus-th">Step</th>
                  <th class="argus-th">Timestamp</th>
                  <th class="argus-th">Category</th>
                  <th class="argus-th">Process &amp; Command</th>
                  <th class="argus-th">Sigma Rule Matched</th>
                </tr>
              </thead>
              <tbody>
                <tr *ngFor="let evt of getCorrelatedEvents(); let i = index" class="argus-tr">
                  <td class="argus-td font-mono text-xs font-semibold text-accent-text">#{{ i + 1 }}</td>
                  <td class="argus-td font-mono text-[11px] text-ink-secondary whitespace-nowrap">{{ evt.timestamp }}</td>
                  <td class="argus-td text-xs text-ink-primary whitespace-nowrap">{{ evt.category }}</td>
                  <td class="argus-td font-mono text-[11.5px] text-ink-primary max-w-md truncate">{{ evt.commandLine }}</td>
                  <td class="argus-td text-xs font-medium text-accent-text">{{ evt.associatedRuleName || 'Baseline hook' }}</td>
                </tr>
                <tr *ngIf="getCorrelatedEvents().length === 0">
                  <td colspan="5">
                    <app-empty-state icon="layers" title="No individual events attached to this incident"></app-empty-state>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <!-- ==================== TAB 5: ANALYST NOTES ==================== -->
      <div *ngIf="activeTab === 'notes'" class="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div class="lg:col-span-5 argus-panel p-4 space-y-3 h-fit">
          <h2 class="text-sm font-semibold text-ink-primary">Append Investigation Note</h2>
          <textarea
            [(ngModel)]="newNoteContent"
            rows="4"
            placeholder="Record forensic findings, containment actions, firewall updates, or conclusions..."
            class="argus-input w-full p-2.5 text-xs"></textarea>
          <div class="flex items-center justify-between gap-2">
            <span class="text-[11px] text-ink-secondary">Author: <strong class="text-ink-primary">Aarya</strong></span>
            <button
              type="button"
              [disabled]="!newNoteContent.trim()"
              (click)="addNote()"
              class="px-3.5 py-1.5 rounded-md bg-accent hover:bg-accent-hover text-white text-xs font-medium disabled:opacity-40 transition-colors">
              Save Note
            </button>
          </div>
        </div>

        <div class="lg:col-span-7 space-y-3">
          <div *ngFor="let n of incident.notes" class="argus-panel p-4 space-y-1.5">
            <div class="flex items-center justify-between text-xs">
              <span class="font-semibold text-ink-primary">{{ n.author }}</span>
              <span class="font-mono text-[11px] text-ink-secondary">{{ n.timestamp }}</span>
            </div>
            <p class="text-xs text-ink-secondary leading-relaxed">{{ n.content }}</p>
          </div>

          <div *ngIf="incident.notes.length === 0" class="argus-panel p-6">
            <app-empty-state icon="file-text" title="No analyst notes recorded yet"></app-empty-state>
          </div>
        </div>
      </div>

      <!-- ==================== TAB 6: FORENSIC EVIDENCE ==================== -->
      <div *ngIf="activeTab === 'evidence'" class="space-y-3">
        <div class="flex items-center justify-between">
          <p class="text-xs text-ink-secondary">
            Simulated demonstration forensic artifacts associated with {{ incident.incidentNumber }}.
          </p>
          <a routerLink="/evidence" class="text-xs font-medium text-accent-text hover:underline inline-flex items-center gap-1">
            <span>Open Evidence Vault</span>
            <app-icon name="chevron-right" [size]="13"></app-icon>
          </a>
        </div>

        <div *ngFor="let ev of getAssociatedEvidence()" class="argus-panel p-4 space-y-2.5">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-mono text-xs font-semibold text-accent-text">{{ ev.evidenceId }}</span>
              <span class="text-xs font-semibold text-ink-primary">{{ ev.fileName }}</span>
              <span class="px-1.5 py-0.5 rounded text-[10.5px] bg-surface-secondary border border-line text-ink-secondary">
                {{ ev.evidenceType }}
              </span>
            </div>
            <app-status-badge [status]="ev.integrityStatus"></app-status-badge>
          </div>

          <div class="font-mono text-[11px] text-ink-secondary">{{ ev.filePath }} &middot; {{ ev.fileSize }}</div>
          <app-code-viewer [code]="ev.sha512Hash" language="hash" title="SHA-512 Digest (Demonstration Value)"></app-code-viewer>
          <p class="text-xs text-ink-secondary">{{ ev.artifactNotes }}</p>
        </div>

        <div *ngIf="getAssociatedEvidence().length === 0" class="argus-panel p-6">
          <app-empty-state icon="database" title="No evidence artifacts linked to this incident"></app-empty-state>
        </div>
      </div>
    </div>
  `
})
export class InvestigationWorkspaceComponent implements OnInit {
  route = inject(ActivatedRoute);
  state = inject(SecurityStateService);

  incident: SecurityIncident | undefined;
  activeTab = 'timeline';
  newNoteContent = '';
  selectedTimelineEvent: TimelineEvent | null = null;
  selectedProcessNode: ProcessNode | null = null;

  timelineEvents: TimelineEvent[] = [];
  processTree: ProcessNode | null = null;

  tabs: ArgusTabItem[] = [];

  ngOnInit(): void {
    this.route.paramMap.subscribe(params => {
      const id = params.get('id') || 'inc-001';
      this.loadIncident(id);
    });
  }

  loadIncident(id: string): void {
    this.incident = this.state.getIncidentById(id) || this.state.incidents()[0];
    if (this.incident) {
      this.timelineEvents = this.state.getTimelineForIncident(this.incident.id);
      this.processTree = this.state.getProcessTreeForIncident(this.incident.id);
      this.selectedTimelineEvent = this.timelineEvents[0] || null;
      this.selectedProcessNode = this.processTree;
      this.refreshTabs();
    }
  }

  private refreshTabs(): void {
    if (!this.incident) return;
    this.tabs = [
      { id: 'timeline', label: 'Attack Timeline', icon: 'clock', count: this.timelineEvents.length },
      { id: 'processTree', label: 'Process Lineage Tree', icon: 'git-branch' },
      { id: 'overview', label: 'Incident Overview', icon: 'file-text' },
      { id: 'correlation', label: 'Correlated Events', icon: 'layers', count: this.incident.correlatedEventIds.length },
      { id: 'notes', label: 'Analyst Notes', icon: 'file-text', count: this.incident.notes.length },
      { id: 'evidence', label: 'Forensic Evidence', icon: 'database', count: this.getAssociatedEvidence().length }
    ];
  }

  getAssociatedEvidence(): ForensicEvidence[] {
    if (!this.incident) return [];
    return this.state.getEvidenceForIncident(this.incident.id);
  }

  getCorrelatedEvents(): SecurityEvent[] {
    if (!this.incident) return [];
    return this.state.events().filter(e => this.incident?.correlatedEventIds.includes(e.id));
  }

  getRuleTitle(ruleId: string): string {
    const r = this.state.getRuleById(ruleId);
    return r ? r.title : ruleId;
  }

  changeStatus(newStatus: IncidentStatus): void {
    if (!this.incident) return;
    this.state.updateIncidentStatus(this.incident.id, newStatus);
    this.incident = this.state.getIncidentById(this.incident.id);
  }

  addNote(): void {
    if (!this.incident || !this.newNoteContent.trim()) return;
    this.state.addIncidentNote(this.incident.id, 'Aarya (Lead Forensic Investigator)', this.newNoteContent.trim());
    this.newNoteContent = '';
    this.incident = this.state.getIncidentById(this.incident.id);
    this.refreshTabs();
  }
}
