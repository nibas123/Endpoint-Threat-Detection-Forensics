import { Component, inject, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ActivatedRoute, RouterModule, Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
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
  imports: [CommonModule, RouterModule, FormsModule, IconComponent],
  template: `
    <div *ngIf="incident" class="space-y-6">
      <!-- Breadcrumb & Top Bar -->
      <div class="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-[#1a2538] pb-4">
        <div class="flex items-center gap-3">
          <a routerLink="/incidents" class="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 transition-colors">
            <app-icon name="chevron-right" [size]="14" classNames="rotate-180"></app-icon>
          </a>
          <div>
            <div class="flex items-center gap-2.5">
              <span class="font-mono text-xs font-bold text-sky-400 bg-sky-950/80 px-2 py-0.5 rounded border border-sky-800/60">
                {{ incident.incidentNumber }}
              </span>
              <h1 class="text-lg font-bold text-slate-100 tracking-tight">{{ incident.title }}</h1>
              <span 
                class="px-2 py-0.5 rounded text-[10px] font-bold font-mono"
                [ngClass]="incident.severity === 'Critical' ? 'bg-red-500/20 text-red-300 border border-red-500/30' : 'bg-amber-500/20 text-amber-300 border border-amber-500/30'">
                {{ incident.severity }}
              </span>
            </div>
            <p class="text-xs text-slate-400 font-mono mt-0.5">
              Target: <a [routerLink]="['/endpoints', incident.endpointId]" class="text-sky-300 hover:underline">{{ incident.hostname }}</a> 
              &bull; First Observed: {{ incident.firstObserved }} &bull; Analyst: {{ incident.analystAssigned }}
            </p>
          </div>
        </div>

        <div class="flex items-center gap-2.5">
          <!-- Status Selector Dropdown -->
          <div class="flex items-center gap-1.5 bg-[#0e1626] px-3 py-1.5 rounded-lg border border-[#1e2d47] text-xs">
            <span class="text-slate-400">Status:</span>
            <select 
              [ngModel]="incident.status" 
              (ngModelChange)="changeStatus($event)"
              class="bg-transparent text-sky-300 font-semibold focus:outline-none cursor-pointer">
              <option value="New">New</option>
              <option value="Investigating">Investigating</option>
              <option value="Contained">Contained</option>
              <option value="Resolved">Resolved</option>
              <option value="False Positive">False Positive</option>
            </select>
          </div>

          <a 
            [routerLink]="['/reports']"
            [queryParams]="{ incident: incident.id }"
            class="px-3.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-sm">
            <app-icon name="printer" [size]="14"></app-icon>
            <span>Generate Forensic Report</span>
          </a>
        </div>
      </div>

      <!-- High Level Incident Summary Card -->
      <div class="p-4 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-4 text-xs font-sans">
        <div>
          <span class="text-slate-400 text-[11px] block">Calculated Threat Risk</span>
          <div class="mt-1 flex items-baseline gap-1">
            <span class="text-2xl font-bold font-mono text-red-400">{{ incident.riskScore }}</span>
            <span class="text-[11px] text-slate-400">/ 100</span>
          </div>
        </div>

        <div>
          <span class="text-slate-400 text-[11px] block">Correlated Telemetry</span>
          <div class="mt-1 font-mono text-xl font-bold text-slate-100">{{ incident.correlatedEventIds.length }} Events</div>
        </div>

        <div>
          <span class="text-slate-400 text-[11px] block">Triggered Sigma Rules</span>
          <div class="mt-1 font-mono text-xl font-bold text-indigo-300">{{ incident.correlatedRuleIds.length }} Rules</div>
        </div>

        <div>
          <span class="text-slate-400 text-[11px] block">MITRE ATT&amp;CK Tactics</span>
          <div class="mt-1 font-mono text-xl font-bold text-sky-400">{{ incident.mitreTechniques.length }} Techniques</div>
        </div>

        <div>
          <span class="text-slate-400 text-[11px] block">Forensic Artifacts</span>
          <div class="mt-1 font-mono text-xl font-bold text-emerald-400">{{ getAssociatedEvidence().length }} Items</div>
        </div>

        <div>
          <span class="text-slate-400 text-[11px] block">Investigation Duration</span>
          <div class="mt-1 font-mono text-base font-bold text-slate-200">22.4 seconds</div>
        </div>
      </div>

      <!-- Navigation Tabs (7 Specialized Forensic Tabs) -->
      <div class="border-b border-slate-800 flex flex-wrap items-center gap-2 text-xs font-medium pb-2">
        <button 
          *ngFor="let tab of tabs" 
          (click)="activeTab = tab.id"
          [class]="activeTab === tab.id ? 'bg-sky-500/15 text-sky-300 border border-sky-500/40' : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40 border border-transparent'"
          class="px-3.5 py-2 transition-all rounded-lg flex items-center gap-2">
          <app-icon [name]="tab.icon" [size]="14"></app-icon>
          <span>{{ tab.label }}</span>
        </button>
      </div>

      <!-- ==================== TAB A: OVERVIEW ==================== -->
      <div *ngIf="activeTab === 'overview'" class="space-y-6">
        <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div class="lg:col-span-2 space-y-6">
            <!-- Root Cause Hypothesis -->
            <div class="p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
              <h3 class="text-sm font-semibold text-slate-100 mb-2 flex items-center gap-2">
                <app-icon name="search" [size]="16" classNames="text-sky-400"></app-icon>
                Root Cause Hypothesis &amp; Incident Summary
              </h3>
              <p class="text-xs text-slate-300 leading-relaxed">{{ incident.description }}</p>
              <div *ngIf="incident.rootCauseHypothesis" class="mt-3 p-3 rounded-lg bg-[#070b14] border border-slate-800 text-xs">
                <strong class="text-sky-400">Investigator Finding:</strong>
                <span class="text-slate-200 ml-1">{{ incident.rootCauseHypothesis }}</span>
              </div>
            </div>

            <!-- Event Correlation Reason -->
            <div class="p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
              <h3 class="text-sm font-semibold text-slate-100 mb-2 flex items-center gap-2">
                <app-icon name="git-branch" [size]="16" classNames="text-indigo-400"></app-icon>
                Event Correlation Logic
              </h3>
              <p class="text-xs text-slate-300 leading-relaxed font-mono text-[11px] bg-[#070b14] p-3 rounded-lg border border-slate-800">
                {{ incident.correlationReason }}
              </p>
            </div>
          </div>

          <!-- Right Column: Host & Triggered Rules Checklist -->
          <div class="space-y-6">
            <div class="p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
              <h3 class="text-sm font-semibold text-slate-100 mb-3 flex items-center gap-2">
                <app-icon name="file-code" [size]="16" classNames="text-amber-400"></app-icon>
                Triggered Sigma Detection Rules
              </h3>
              <div class="space-y-2">
                <div 
                  *ngFor="let ruleId of incident.correlatedRuleIds" 
                  class="p-2.5 rounded-lg bg-[#070b14] border border-slate-800 flex items-center justify-between text-xs">
                  <div class="flex items-center gap-2">
                    <span class="font-mono text-sky-400 font-bold text-[11px]">{{ ruleId }}</span>
                    <span class="text-slate-300 font-medium truncate max-w-[170px]">
                      {{ getRuleTitle(ruleId) }}
                    </span>
                  </div>
                  <a routerLink="/rules" class="text-slate-400 hover:text-sky-400">
                    <app-icon name="external-link" [size]="13"></app-icon>
                  </a>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- ==================== TAB B: ATTACK TIMELINE ==================== -->
      <div *ngIf="activeTab === 'timeline'" class="space-y-6">
        <div class="p-6 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
          <div class="flex items-center justify-between mb-6">
            <div>
              <h3 class="text-sm font-semibold text-slate-100 flex items-center gap-2">
                <app-icon name="clock" [size]="16" classNames="text-sky-400"></app-icon>
                Chronological Attack Timeline Reconstruction
              </h3>
              <p class="text-xs text-slate-400 mt-0.5">Sequential attack staging from initial access to persistence establishment.</p>
            </div>
            <span class="text-xs font-mono text-slate-400">{{ timelineEvents.length }} Forensic Milestones</span>
          </div>

          <!-- Chronological Visual Timeline Flow -->
          <div class="relative pl-6 space-y-8 before:absolute before:left-2.5 before:top-3 before:bottom-3 before:w-0.5 before:bg-slate-800">
            <div 
              *ngFor="let item of timelineEvents; let i = index" 
              class="relative group cursor-pointer"
              (click)="selectedTimelineEvent = item">
              
              <!-- Timeline Node Marker -->
              <div 
                class="absolute -left-6 top-1 w-5 h-5 rounded-full border-2 flex items-center justify-center transition-all"
                [ngClass]="{
                  'bg-red-500 border-red-300 shadow-md shadow-red-500/50': item.severity === 'Critical',
                  'bg-orange-500 border-orange-300 shadow-md shadow-orange-500/50': item.severity === 'High',
                  'bg-amber-500 border-amber-300': item.severity === 'Medium',
                  'bg-sky-500 border-sky-300': item.severity === 'Low' || item.severity === 'Informational'
                }">
                <span class="w-1.5 h-1.5 rounded-full bg-white"></span>
              </div>

              <!-- Timeline Event Box -->
              <div 
                class="p-4 rounded-xl bg-[#070b14] border border-[#1a2538] hover:border-sky-500/50 transition-all text-xs"
                [ngClass]="selectedTimelineEvent?.id === item.id ? 'ring-1 ring-sky-500 border-sky-500 bg-[#0e172a]' : ''">
                <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-1 mb-1.5">
                  <div class="flex items-center gap-2">
                    <span class="font-mono text-sky-400 font-bold text-xs">{{ item.timestamp }}</span>
                    <span class="text-slate-400 font-mono text-[10px]">PID: {{ item.pid || 'N/A' }}</span>
                    <span class="text-slate-200 font-bold text-xs">{{ item.title }}</span>
                  </div>
                  <div class="flex items-center gap-1.5">
                    <span *ngIf="item.mitreTechnique" class="font-mono text-[10px] text-sky-300 bg-sky-950 px-1.5 py-0.5 rounded border border-sky-800/40">
                      {{ item.mitreTechnique }}
                    </span>
                    <span 
                      class="px-2 py-0.5 rounded text-[10px] font-semibold"
                      [ngClass]="item.severity === 'Critical' ? 'bg-red-500/20 text-red-300 border border-red-500/30' : (item.severity === 'High' ? 'bg-orange-500/20 text-orange-300' : 'bg-slate-800 text-slate-300')">
                      {{ item.severity }}
                    </span>
                  </div>
                </div>

                <p class="text-slate-300 leading-relaxed font-mono text-[11px] break-all bg-black/40 p-2 rounded border border-slate-900 mt-2">
                  {{ item.description }}
                </p>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- ==================== TAB C: PROCESS TREE ==================== -->
      <div *ngIf="activeTab === 'processTree'" class="space-y-6">
        <div class="p-6 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
          <div class="flex items-center justify-between mb-4">
            <div>
              <h3 class="text-sm font-semibold text-slate-100 flex items-center gap-2">
                <app-icon name="git-branch" [size]="16" classNames="text-sky-400"></app-icon>
                Correlated Windows Process Execution Tree
              </h3>
              <p class="text-xs text-slate-400 mt-0.5">Parent-child lineage displaying malicious process spawning.</p>
            </div>
            <div class="flex items-center gap-3 text-xs">
              <span class="flex items-center gap-1.5"><span class="w-2.5 h-2.5 rounded bg-red-500"></span> Malicious / Critical</span>
              <span class="flex items-center gap-1.5"><span class="w-2.5 h-2.5 rounded bg-slate-600"></span> Benign System Host</span>
            </div>
          </div>

          <!-- Tree Visual Hierarchy -->
          <div *ngIf="processTree" class="p-4 rounded-xl bg-[#070b14] border border-slate-800 overflow-x-auto">
            <ng-container *ngTemplateOutlet="processNodeTpl; context: { node: processTree, depth: 0 }"></ng-container>
          </div>
        </div>

        <!-- Node Recursive Template -->
        <ng-template #processNodeTpl let-node="node" let-depth="depth">
          <div [style.margin-left.px]="depth * 28" class="relative my-2">
            <!-- Connecting elbow indicator for children -->
            <div *ngIf="depth > 0" class="absolute -left-5 top-4 w-4 h-0.5 bg-slate-700"></div>
            
            <div 
              class="p-3.5 rounded-xl border transition-all text-xs"
              [ngClass]="node.isSuspicious ? 'bg-red-950/25 border-red-500/40 text-red-100 shadow-sm shadow-red-900/20' : 'bg-[#0b1220] border-slate-800 text-slate-300'">
              
              <div class="flex items-center justify-between gap-3">
                <div class="flex items-center gap-2">
                  <span 
                    class="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold"
                    [ngClass]="node.isSuspicious ? 'bg-red-500/30 text-red-300' : 'bg-slate-800 text-slate-400'">
                    PID: {{ node.processId }}
                  </span>
                  <span class="font-bold text-sm" [ngClass]="node.isSuspicious ? 'text-red-300' : 'text-slate-100'">
                    {{ node.processName }}
                  </span>
                  <span class="text-[11px] text-slate-400 font-mono">PPID: {{ node.parentProcessId }}</span>
                </div>

                <div class="flex items-center gap-2 text-[11px] font-mono">
                  <span class="text-slate-400">{{ node.startTime }}</span>
                  <span 
                    *ngIf="node.threatLevel"
                    class="px-2 py-0.5 rounded text-[10px] font-bold font-sans"
                    [ngClass]="node.threatLevel === 'Critical' ? 'bg-red-500 text-white' : (node.threatLevel === 'High' ? 'bg-orange-500 text-white' : 'bg-slate-800 text-white')">
                    {{ node.threatLevel }}
                  </span>
                </div>
              </div>

              <!-- Executable command line -->
              <div class="mt-2 font-mono text-[11px] text-sky-200/90 bg-black/50 p-2 rounded border border-slate-800/80 break-all select-all">
                {{ node.commandLine }}
              </div>
            </div>

            <!-- Recursive Children -->
            <div *ngIf="node.children && node.children.length > 0" class="mt-1">
              <ng-container *ngFor="let child of node.children">
                <ng-container *ngTemplateOutlet="processNodeTpl; context: { node: child, depth: depth + 1 }"></ng-container>
              </ng-container>
            </div>
          </div>
        </ng-template>
      </div>

      <!-- ==================== TAB D: EVENT CORRELATION ==================== -->
      <div *ngIf="activeTab === 'correlation'" class="space-y-6">
        <div class="p-6 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
          <h3 class="text-sm font-semibold text-slate-100 mb-2 flex items-center gap-2">
            <app-icon name="layers" [size]="16" classNames="text-sky-400"></app-icon>
            Multi-Stage Event Correlation Graph
          </h3>
          <p class="text-xs text-slate-400 mb-4">
            How the ARGUS Correlation Engine clustered isolated Sysmon telemetry into an actionable attack chain.
          </p>

          <div class="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
            <div class="p-3.5 rounded-xl bg-[#070b14] border border-slate-800">
              <span class="text-slate-400 text-[11px]">Primary Correlation Pivot</span>
              <div class="text-sm font-mono font-bold text-sky-400 mt-1">Host WIN-CLIENT-001 &bull; Logon 0x3E7</div>
              <p class="text-[10px] text-slate-400 mt-1">All events occurred within the same authenticated Windows session context.</p>
            </div>

            <div class="p-3.5 rounded-xl bg-[#070b14] border border-slate-800">
              <span class="text-slate-400 text-[11px]">Temporal Proximity Window</span>
              <div class="text-sm font-mono font-bold text-emerald-400 mt-1">&Delta;t = 22 seconds</div>
              <p class="text-[10px] text-slate-400 mt-1">Threshold limit: 300s. Events occurred in rapid automated succession.</p>
            </div>

            <div class="p-3.5 rounded-xl bg-[#070b14] border border-slate-800">
              <span class="text-slate-400 text-[11px]">Process Lineage Verification</span>
              <div class="text-sm font-mono font-bold text-amber-400 mt-1">4 Spawning Hops Verified</div>
              <p class="text-[10px] text-slate-400 mt-1">Direct parent-child link between Word, PowerShell, Cmd, and update_agent.</p>
            </div>
          </div>

          <!-- Correlated Raw Events Table -->
          <div class="rounded-xl border border-slate-800 overflow-hidden">
            <table class="w-full text-left text-xs font-mono">
              <thead class="bg-[#080d17] border-b border-slate-800 text-slate-400 text-[11px]">
                <tr>
                  <th class="py-2.5 px-3">Step</th>
                  <th class="py-2.5 px-3">Timestamp</th>
                  <th class="py-2.5 px-3">Category</th>
                  <th class="py-2.5 px-3">Process &amp; Command</th>
                  <th class="py-2.5 px-3">Rule Matched</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-slate-800/60">
                <tr *ngFor="let evt of getCorrelatedEvents(); let i = index" class="hover:bg-slate-800/30">
                  <td class="py-2.5 px-3 font-bold text-sky-400">#{{ i + 1 }}</td>
                  <td class="py-2.5 px-3 text-slate-400">{{ evt.timestamp }}</td>
                  <td class="py-2.5 px-3 font-sans text-slate-300">{{ evt.category }}</td>
                  <td class="py-2.5 px-3 text-slate-200 truncate max-w-sm">{{ evt.commandLine }}</td>
                  <td class="py-2.5 px-3 text-amber-400 font-sans font-semibold">{{ evt.associatedRuleName || 'Baseline hook' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <!-- ==================== TAB E: MITRE ATT&CK MAPPING ==================== -->
      <div *ngIf="activeTab === 'mitre'" class="space-y-6">
        <div class="p-6 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
          <h3 class="text-sm font-semibold text-slate-100 mb-2 flex items-center gap-2">
            <app-icon name="shield" [size]="16" classNames="text-sky-400"></app-icon>
            MITRE ATT&amp;CK Enterprise Technique Matrix
          </h3>
          <p class="text-xs text-slate-400 mb-4">Adversary tactics and techniques identified across this incident's correlated events.</p>

          <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            <div 
              *ngFor="let t of incident.mitreTechniques" 
              class="p-4 rounded-xl bg-[#070b14] border border-slate-800 hover:border-sky-500/40 transition-colors">
              <div class="flex items-center justify-between text-xs mb-2">
                <span class="font-mono font-bold text-sky-400 text-sm">{{ t.id }}</span>
                <span class="text-[10px] uppercase font-semibold px-2 py-0.5 rounded bg-sky-950 text-sky-300 border border-sky-800/60">
                  {{ t.tactic }}
                </span>
              </div>
              <h4 class="text-xs font-semibold text-slate-100 mb-1">{{ t.name }}</h4>
              <p class="text-[11px] text-slate-400">Validated through Sysmon process creation and command line analysis.</p>
            </div>
          </div>
        </div>
      </div>

      <!-- ==================== TAB F: INVESTIGATION NOTES ==================== -->
      <div *ngIf="activeTab === 'notes'" class="space-y-6">
        <div class="p-6 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm space-y-4">
          <h3 class="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <app-icon name="file-text" [size]="16" classNames="text-sky-400"></app-icon>
            Forensic Investigator Findings &amp; Analyst Log
          </h3>

          <!-- Add Note Form -->
          <div class="p-4 rounded-xl bg-[#070b14] border border-slate-800 space-y-3">
            <label class="block text-xs font-semibold text-slate-300">Append Finding or Action Item</label>
            <textarea 
              [(ngModel)]="newNoteContent" 
              rows="3"
              placeholder="Record forensic observation, containment action, firewall rule update, or conclusions..."
              class="w-full p-2.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-sky-500 placeholder-slate-400"></textarea>
            
            <div class="flex justify-between items-center">
              <span class="text-[11px] text-slate-400">Logged as: <strong class="text-slate-300">Aarya (Lead Forensic Investigator)</strong></span>
              <button 
                [disabled]="!newNoteContent.trim()"
                (click)="addNote()"
                class="px-3.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold disabled:opacity-40 transition-colors">
                Save Note to Case
              </button>
            </div>
          </div>

          <!-- Existing Notes List -->
          <div class="space-y-3">
            <div 
              *ngFor="let n of incident.notes" 
              class="p-4 rounded-xl bg-[#070b14] border border-slate-800 text-xs">
              <div class="flex items-center justify-between mb-1.5">
                <span class="font-semibold text-sky-400">{{ n.author }}</span>
                <span class="font-mono text-[11px] text-slate-400">{{ n.timestamp }}</span>
              </div>
              <p class="text-slate-300 leading-relaxed">{{ n.content }}</p>
            </div>
          </div>
        </div>
      </div>

      <!-- ==================== TAB G: FORENSIC EVIDENCE ==================== -->
      <div *ngIf="activeTab === 'evidence'" class="space-y-6">
        <div class="p-6 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
          <div class="flex items-center justify-between mb-4">
            <div>
              <h3 class="text-sm font-semibold text-slate-100 flex items-center gap-2">
                <app-icon name="database" [size]="16" classNames="text-emerald-400"></app-icon>
                Seized Forensic Evidence &amp; Artifact Hashes
              </h3>
              <p class="text-xs text-slate-400 mt-0.5">Cryptographically hashed binary and log artifacts tied to this incident.</p>
            </div>
            <a routerLink="/evidence" class="text-xs text-sky-400 hover:underline">Full Evidence Vault &rarr;</a>
          </div>

          <div class="space-y-3">
            <div 
              *ngFor="let ev of getAssociatedEvidence()" 
              class="p-4 rounded-xl bg-[#070b14] border border-slate-800 text-xs font-sans">
              <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-1 mb-2">
                <div class="flex items-center gap-2">
                  <span class="font-mono font-bold text-sky-400">{{ ev.evidenceId }}</span>
                  <span class="font-bold text-slate-100">{{ ev.fileName }}</span>
                  <span class="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px]">{{ ev.evidenceType }}</span>
                </div>
                <span class="text-[10px] font-semibold text-emerald-400 bg-emerald-950/60 px-2 py-0.5 rounded border border-emerald-800/40">
                  {{ ev.integrityStatus }}
                </span>
              </div>

              <div class="font-mono text-[11px] text-slate-400 mb-1">Path: {{ ev.filePath }}</div>
              <div class="font-mono text-[11px] text-sky-300 break-all bg-black/40 p-1.5 rounded border border-slate-900 select-all">
                SHA-256: {{ ev.sha256Hash }}
              </div>
              <p class="text-slate-300 mt-2 text-[11px]">{{ ev.artifactNotes }}</p>
            </div>

            <div *ngIf="getAssociatedEvidence().length === 0" class="p-8 text-center text-slate-400 text-xs">
              No evidence artifacts currently attached to this case.
            </div>
          </div>
        </div>
      </div>
    </div>
  `
})
export class InvestigationWorkspaceComponent implements OnInit {
  route = inject(ActivatedRoute);
  state = inject(SecurityStateService);

  incident: SecurityIncident | undefined;
  activeTab: string = 'timeline';
  newNoteContent = '';
  selectedTimelineEvent: TimelineEvent | null = null;

  timelineEvents: TimelineEvent[] = [];
  processTree: ProcessNode | null = null;

  tabs = [
    { id: 'timeline', label: 'Attack Timeline', icon: 'clock' },
    { id: 'processTree', label: 'Process Lineage Tree', icon: 'git-branch' },
    { id: 'overview', label: 'Incident Overview', icon: 'file-text' },
    { id: 'correlation', label: 'Event Correlation', icon: 'layers' },
    { id: 'mitre', label: 'MITRE ATT&CK', icon: 'shield' },
    { id: 'notes', label: 'Analyst Findings', icon: 'file-text' },
    { id: 'evidence', label: 'Forensic Evidence', icon: 'database' }
  ];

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
    }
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
    this.incident.status = newStatus;
  }

  addNote(): void {
    if (!this.incident || !this.newNoteContent.trim()) return;
    this.state.addIncidentNote(this.incident.id, 'Aarya (Lead Forensic Investigator)', this.newNoteContent.trim());
    this.newNoteContent = '';
    // Reload incident to refresh notes
    this.incident = this.state.getIncidentById(this.incident.id);
  }
}


