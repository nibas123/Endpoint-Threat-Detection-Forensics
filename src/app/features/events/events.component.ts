import { Component, inject, computed } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { RouterModule } from '@angular/router';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { SecurityEvent, EventCategory, SeverityLevel } from '../../core/models/security.models';

@Component({
  selector: 'app-events',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule, IconComponent],
  template: `
    <div class="space-y-6">
      <!-- Page Header -->
      <div class="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#1a2538] pb-4">
        <div>
          <h1 class="text-xl font-bold text-slate-100 tracking-tight flex items-center gap-2.5">
            <app-icon name="terminal" [size]="22" classNames="text-sky-400"></app-icon>
            Security Telemetry &amp; Event Explorer
          </h1>
          <p class="text-xs text-slate-400 mt-1">
            Real-time Windows Sysmon event logs, process execution telemetry, and Sigma rule matching stream.
          </p>
        </div>

        <div class="flex items-center gap-2.5">
          <button 
            (click)="exportEventJson()" 
            class="px-3.5 py-1.5 rounded-lg bg-[#0e1626] hover:bg-[#152238] border border-[#1e2d47] text-slate-200 text-xs font-medium flex items-center gap-2 transition-colors">
            <app-icon name="download" [size]="14"></app-icon>
            <span>Export EVTX/JSON</span>
          </button>
        </div>
      </div>

      <!-- Filters & Telemetry Query Bar -->
      <div class="p-4 rounded-xl bg-[#0c1322] border border-[#1b263b] space-y-3">
        <div class="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3">
          <!-- Search Box -->
          <div class="relative flex-1">
            <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
              <app-icon name="search" [size]="14"></app-icon>
            </div>
            <input 
              type="text" 
              [(ngModel)]="searchQuery" 
              placeholder="Search command line, image path, process name, rule ID, or user..."
              class="w-full pl-9 pr-3 py-1.5 bg-[#070b14] border border-[#1e2d47] focus:border-sky-500 rounded-lg text-xs text-slate-200 placeholder-slate-400 focus:outline-none">
          </div>

          <!-- Category Filter -->
          <div class="flex flex-wrap items-center gap-2 text-xs">
            <div class="flex items-center gap-1.5 bg-[#070b14] px-2.5 py-1 rounded-lg border border-[#1e2d47]">
              <span class="text-slate-400">Category:</span>
              <select 
                [(ngModel)]="selectedCategory"
                class="bg-transparent text-slate-200 focus:outline-none cursor-pointer">
                <option value="ALL">All Categories</option>
                <option value="Process Creation">Process Creation (ID 1)</option>
                <option value="Network Connection">Network Connection (ID 3)</option>
                <option value="File Creation">File Creation (ID 11)</option>
                <option value="Registry Modification">Registry Modification (ID 13)</option>
                <option value="Authentication">Authentication (ID 4624)</option>
                <option value="PowerShell Execution">PowerShell Execution</option>
              </select>
            </div>

            <!-- Severity Filter -->
            <div class="flex items-center gap-1.5 bg-[#070b14] px-2.5 py-1 rounded-lg border border-[#1e2d47]">
              <span class="text-slate-400">Severity:</span>
              <select 
                [(ngModel)]="selectedSeverity"
                class="bg-transparent text-slate-200 focus:outline-none cursor-pointer">
                <option value="ALL">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Informational">Informational</option>
              </select>
            </div>

            <!-- Endpoint Filter -->
            <div class="flex items-center gap-1.5 bg-[#070b14] px-2.5 py-1 rounded-lg border border-[#1e2d47]">
              <span class="text-slate-400">Endpoint:</span>
              <select 
                [(ngModel)]="selectedEndpoint"
                class="bg-transparent text-slate-200 focus:outline-none cursor-pointer">
                <option value="ALL">All Endpoints</option>
                <option *ngFor="let ep of state.endpoints()" [value]="ep.hostname">{{ ep.hostname }}</option>
              </select>
            </div>

            <button 
              *ngIf="searchQuery || selectedCategory !== 'ALL' || selectedSeverity !== 'ALL' || selectedEndpoint !== 'ALL'"
              (click)="resetFilters()"
              class="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs transition-colors">
              Reset Filters
            </button>
          </div>
        </div>
      </div>

      <!-- Events Telemetry Table -->
      <div class="rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm overflow-hidden">
        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs font-mono">
            <thead>
              <tr class="bg-[#080d17] border-b border-slate-800 text-slate-400 text-[11px] font-semibold tracking-wider font-sans">
                <th class="py-3 px-3">Timestamp (UTC)</th>
                <th class="py-3 px-3">Event ID</th>
                <th class="py-3 px-3">Hostname</th>
                <th class="py-3 px-3">Category</th>
                <th class="py-3 px-3">Process Name</th>
                <th class="py-3 px-3">User</th>
                <th class="py-3 px-3">Severity</th>
                <th class="py-3 px-3">Associated Sigma Rule</th>
                <th class="py-3 px-3 text-right font-sans">Actions</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-800/60">
              <tr 
                *ngFor="let evt of paginatedEvents()" 
                (click)="openEventModal(evt)"
                class="hover:bg-slate-800/40 transition-colors cursor-pointer group">
                <td class="py-2.5 px-3 text-slate-400 text-[11px] whitespace-nowrap">{{ evt.timestamp }}</td>
                <td class="py-2.5 px-3 text-sky-400 font-bold">{{ evt.eventId }}</td>
                <td class="py-2.5 px-3 text-slate-200 font-semibold group-hover:text-sky-300">{{ evt.hostname }}</td>
                <td class="py-2.5 px-3 font-sans">
                  <span class="px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700 text-[10px]">
                    {{ evt.category }}
                  </span>
                </td>
                <td class="py-2.5 px-3 font-bold" [ngClass]="evt.severity === 'Critical' ? 'text-red-400' : 'text-slate-200'">
                  {{ evt.processName }}
                </td>
                <td class="py-2.5 px-3 text-slate-400 text-[11px]">{{ evt.user }}</td>
                <td class="py-2.5 px-3 font-sans">
                  <span 
                    class="px-2 py-0.5 rounded text-[10px] font-semibold"
                    [ngClass]="{
                      'bg-red-500/20 text-red-300 border border-red-500/30': evt.severity === 'Critical',
                      'bg-orange-500/20 text-orange-300 border border-orange-500/30': evt.severity === 'High',
                      'bg-amber-500/20 text-amber-300 border border-amber-500/30': evt.severity === 'Medium',
                      'bg-sky-500/20 text-sky-300 border border-sky-500/30': evt.severity === 'Low',
                      'bg-slate-800 text-slate-400': evt.severity === 'Informational'
                    }">
                    {{ evt.severity }}
                  </span>
                </td>
                <td class="py-2.5 px-3 font-sans">
                  <div *ngIf="evt.associatedRuleName" class="text-amber-300 font-medium truncate max-w-xs text-[11px] flex items-center gap-1.5">
                    <span class="font-mono text-sky-400 font-bold">{{ evt.associatedRuleId }}</span>
                    <span>&bull;</span>
                    <span class="truncate">{{ evt.associatedRuleName }}</span>
                  </div>
                  <span *ngIf="!evt.associatedRuleName" class="text-slate-400 text-[11px]">
                    Baseline telemetry
                  </span>
                </td>
                <td class="py-2.5 px-3 text-right font-sans">
                  <button class="px-2 py-1 rounded bg-[#070b14] hover:bg-slate-800 text-slate-300 text-[10px] border border-slate-800">
                    Inspect
                  </button>
                </td>
              </tr>

              <tr *ngIf="paginatedEvents().length === 0">
                <td colspan="9" class="py-12 text-center text-slate-400 text-xs font-sans">
                  <app-icon name="search" [size]="24" classNames="mx-auto mb-2 text-slate-400"></app-icon>
                  No events found matching the specified query or category filters.
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- Pagination -->
        <div class="px-4 py-3 bg-[#080d17] border-t border-slate-800 flex items-center justify-between text-xs text-slate-400 font-sans">
          <div>
            Showing {{ ((currentPage - 1) * pageSize) + 1 }} to {{ Math.min(currentPage * pageSize, filteredEvents().length) }} of {{ filteredEvents().length }} security events
          </div>
          <div class="flex items-center gap-1.5">
            <button 
              [disabled]="currentPage === 1"
              (click)="currentPage = currentPage - 1"
              class="px-2.5 py-1 rounded bg-[#0e1626] border border-slate-800 text-slate-300 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-800 transition-colors">
              Previous
            </button>
            <span class="px-2 font-mono text-slate-200">Page {{ currentPage }} of {{ totalPages() }}</span>
            <button 
              [disabled]="currentPage >= totalPages()"
              (click)="currentPage = currentPage + 1"
              class="px-2.5 py-1 rounded bg-[#0e1626] border border-slate-800 text-slate-300 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-800 transition-colors">
              Next
            </button>
          </div>
        </div>
      </div>

      <!-- Complete Event Detail Modal / Slide-over -->
      <div 
        *ngIf="selectedEvent" 
        class="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4 animate-fade-in">
        <div class="bg-[#0e1626] border border-[#253755] rounded-xl max-w-2xl w-full shadow-2xl overflow-hidden max-h-[90vh] flex flex-col">
          <!-- Modal Header -->
          <div class="p-4 border-b border-slate-800 flex items-center justify-between bg-[#090d16]">
            <div class="flex items-center gap-2.5">
              <span 
                class="px-2 py-0.5 rounded text-[10px] font-bold font-sans uppercase"
                [ngClass]="selectedEvent.severity === 'Critical' ? 'bg-red-500/20 text-red-300 border border-red-500/30' : 'bg-amber-500/20 text-amber-300 border border-amber-500/30'">
                {{ selectedEvent.severity }}
              </span>
              <h3 class="text-sm font-bold font-mono text-slate-100">
                Sysmon Event Record (ID: {{ selectedEvent.eventId }})
              </h3>
            </div>
            <button (click)="selectedEvent = null" class="text-slate-400 hover:text-slate-100">
              <app-icon name="x" [size]="16"></app-icon>
            </button>
          </div>

          <!-- Modal Body -->
          <div class="p-5 overflow-y-auto space-y-4 text-xs font-sans">
            <!-- Event Header Metadata Grid -->
            <div class="grid grid-cols-2 gap-3 p-3 rounded-lg bg-[#070b14] border border-slate-800 font-mono text-[11px]">
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">Timestamp</span>
                <span class="text-slate-200">{{ selectedEvent.timestamp }}</span>
              </div>
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">Target Hostname</span>
                <span class="text-sky-400 font-semibold">{{ selectedEvent.hostname }}</span>
              </div>
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">Process ID (PID)</span>
                <span class="text-slate-200">{{ selectedEvent.processId }}</span>
              </div>
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">Parent PID (PPID)</span>
                <span class="text-slate-200">{{ selectedEvent.parentProcessId || 'N/A' }} ({{ selectedEvent.parentProcessName || 'system' }})</span>
              </div>
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">Security User Context</span>
                <span class="text-slate-200">{{ selectedEvent.user }}</span>
              </div>
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">Telemetry Category</span>
                <span class="text-emerald-400 font-semibold">{{ selectedEvent.category }}</span>
              </div>
            </div>

            <!-- Command Line Execution Context -->
            <div>
              <label class="block text-slate-400 text-xs font-semibold mb-1">Process Execution Command Line</label>
              <div class="p-3 rounded-lg bg-black/60 border border-slate-800 font-mono text-xs text-sky-200 break-all select-all">
                {{ selectedEvent.commandLine }}
              </div>
            </div>

            <!-- Image File Path -->
            <div>
              <label class="block text-slate-400 text-xs font-semibold mb-1">Binary Image Path</label>
              <div class="p-2.5 rounded-lg bg-black/40 border border-slate-800 font-mono text-[11px] text-slate-300 break-all">
                {{ selectedEvent.imagePath }}
              </div>
            </div>

            <!-- Associated Sigma Detection Rule (if triggered) -->
            <div *ngIf="selectedEvent.associatedRuleName" class="p-3 rounded-lg bg-amber-950/20 border border-amber-800/40 space-y-1.5">
              <div class="flex items-center justify-between text-amber-300 font-semibold">
                <span class="flex items-center gap-1.5">
                  <app-icon name="file-code" [size]="14"></app-icon>
                  <span>Matched Sigma Rule: {{ selectedEvent.associatedRuleName }}</span>
                </span>
                <span class="font-mono text-xs">{{ selectedEvent.associatedRuleId }}</span>
              </div>
              <div *ngIf="selectedEvent.mitreTechniqueId" class="text-[11px] text-slate-300">
                Mapped MITRE ATT&amp;CK: <strong class="text-sky-300 font-mono">{{ selectedEvent.mitreTechniqueId }}</strong> ({{ selectedEvent.mitreTechniqueName }})
              </div>
            </div>

            <!-- Related Incidents Navigation -->
            <div class="pt-2 border-t border-slate-800 flex items-center justify-between">
              <span class="text-slate-400 text-[11px]">Correlated in ARGUS threat database</span>
              <a 
                routerLink="/incidents" 
                (click)="selectedEvent = null"
                class="text-sky-400 hover:text-sky-300 text-xs font-medium flex items-center gap-1">
                <span>View Correlated Incidents &rarr;</span>
              </a>
            </div>
          </div>

          <!-- Modal Footer -->
          <div class="p-3 bg-[#090d16] border-t border-slate-800 flex justify-end">
            <button 
              (click)="selectedEvent = null"
              class="px-4 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium">
              Close Details
            </button>
          </div>
        </div>
      </div>
    </div>
  `
})
export class EventsComponent {
  state = inject(SecurityStateService);
  Math = Math;

  searchQuery = '';
  selectedCategory = 'ALL';
  selectedSeverity = 'ALL';
  selectedEndpoint = 'ALL';

  currentPage = 1;
  pageSize = 12;

  selectedEvent: SecurityEvent | null = null;

  filteredEvents = computed(() => {
    let list = this.state.events();
    const q = this.searchQuery.toLowerCase().trim();

    if (q) {
      list = list.filter(e => 
        e.commandLine.toLowerCase().includes(q) ||
        e.processName.toLowerCase().includes(q) ||
        e.hostname.toLowerCase().includes(q) ||
        e.imagePath.toLowerCase().includes(q) ||
        e.user.toLowerCase().includes(q) ||
        (e.associatedRuleId && e.associatedRuleId.toLowerCase().includes(q)) ||
        (e.associatedRuleName && e.associatedRuleName.toLowerCase().includes(q))
      );
    }

    if (this.selectedCategory !== 'ALL') {
      list = list.filter(e => e.category === this.selectedCategory);
    }

    if (this.selectedSeverity !== 'ALL') {
      list = list.filter(e => e.severity === this.selectedSeverity);
    }

    if (this.selectedEndpoint !== 'ALL') {
      list = list.filter(e => e.hostname === this.selectedEndpoint);
    }

    return list;
  });

  totalPages = computed(() => Math.ceil(this.filteredEvents().length / this.pageSize) || 1);

  paginatedEvents = computed(() => {
    const start = (this.currentPage - 1) * this.pageSize;
    return this.filteredEvents().slice(start, start + this.pageSize);
  });

  openEventModal(evt: SecurityEvent): void {
    this.selectedEvent = evt;
  }

  resetFilters(): void {
    this.searchQuery = '';
    this.selectedCategory = 'ALL';
    this.selectedSeverity = 'ALL';
    this.selectedEndpoint = 'ALL';
    this.currentPage = 1;
  }

  exportEventJson(): void {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(this.filteredEvents(), null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', 'ARGUS_security_events_export.json');
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
    this.state.showToast('Export Completed', 'Filtered telemetry exported as JSON archive.', 'success');
  }
}


