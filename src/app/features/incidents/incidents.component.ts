import { Component, inject, computed } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule, Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { SecurityIncident, IncidentStatus, SeverityLevel } from '../../core/models/security.models';

@Component({
  selector: 'app-incidents',
  standalone: true,
  imports: [CommonModule, RouterModule, FormsModule, IconComponent],
  template: `
    <div class="space-y-6">
      <!-- Header -->
      <div class="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#1a2538] pb-4">
        <div>
          <h1 class="text-xl font-bold text-slate-100 tracking-tight flex items-center gap-2.5">
            <app-icon name="alert-triangle" [size]="22" classNames="text-amber-400"></app-icon>
            Correlated Security Incidents
          </h1>
          <p class="text-xs text-slate-400 mt-1">
            Rule-driven automated event correlation, multi-stage attack grouping, and incident investigation dispatch.
          </p>
        </div>

        <div class="flex items-center gap-2.5">
          <span class="text-xs text-slate-400 font-mono">
            Active Threats: <strong class="text-red-400">{{ state.criticalIncidentsCount() }} Critical</strong> / {{ state.activeThreatsCount() }} Total
          </span>
        </div>
      </div>

      <!-- Quick Metrics Grid -->
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Total Incidents</span>
            <div class="text-xl font-bold font-mono text-slate-100 mt-0.5">{{ totalIncidents() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-slate-800 text-slate-300">
            <app-icon name="layers" [size]="16"></app-icon>
          </div>
        </div>

        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Under Investigation</span>
            <div class="text-xl font-bold font-mono text-sky-400 mt-0.5">{{ investigatingCount() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-sky-950/60 text-sky-400 border border-sky-800/40">
            <app-icon name="search" [size]="16"></app-icon>
          </div>
        </div>

        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">New / Unassigned</span>
            <div class="text-xl font-bold font-mono text-amber-400 mt-0.5">{{ newCount() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-amber-950/60 text-amber-400 border border-amber-800/40">
            <app-icon name="alert-circle" [size]="16"></app-icon>
          </div>
        </div>

        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Contained &amp; Resolved</span>
            <div class="text-xl font-bold font-mono text-emerald-400 mt-0.5">{{ resolvedCount() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-emerald-950/60 text-emerald-400 border border-emerald-800/40">
            <app-icon name="shield-check" [size]="16"></app-icon>
          </div>
        </div>
      </div>

      <!-- Filters & Search Toolbar -->
      <div class="p-4 rounded-xl bg-[#0c1322] border border-[#1b263b] flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        <!-- Search Input -->
        <div class="relative flex-1 max-w-sm">
          <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
            <app-icon name="search" [size]="14"></app-icon>
          </div>
          <input 
            type="text" 
            [(ngModel)]="searchQuery" 
            placeholder="Search incident number, title, endpoint, or analyst..."
            class="w-full pl-9 pr-3 py-1.5 bg-[#070b14] border border-[#1e2d47] focus:border-sky-500 rounded-lg text-xs text-slate-200 placeholder-slate-400 focus:outline-none">
        </div>

        <!-- Filter Dropdowns -->
        <div class="flex flex-wrap items-center gap-2.5 text-xs">
          <!-- Status Filter -->
          <div class="flex items-center gap-1.5 bg-[#070b14] px-2.5 py-1 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400">Status:</span>
            <select 
              [(ngModel)]="statusFilter"
              class="bg-transparent text-slate-200 focus:outline-none cursor-pointer">
              <option value="ALL">All Statuses</option>
              <option value="New">New</option>
              <option value="Investigating">Investigating</option>
              <option value="Contained">Contained</option>
              <option value="Resolved">Resolved</option>
              <option value="False Positive">False Positive</option>
            </select>
          </div>

          <!-- Severity Filter -->
          <div class="flex items-center gap-1.5 bg-[#070b14] px-2.5 py-1 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400">Severity:</span>
            <select 
              [(ngModel)]="severityFilter"
              class="bg-transparent text-slate-200 focus:outline-none cursor-pointer">
              <option value="ALL">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>

          <!-- Sort Filter -->
          <div class="flex items-center gap-1.5 bg-[#070b14] px-2.5 py-1 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400">Sort:</span>
            <select 
              [(ngModel)]="sortBy"
              class="bg-transparent text-slate-200 focus:outline-none cursor-pointer">
              <option value="riskDesc">Risk Score (High to Low)</option>
              <option value="timeDesc">Recently Detected</option>
              <option value="eventsDesc">Correlated Events Count</option>
            </select>
          </div>
        </div>
      </div>

      <!-- Incidents Table -->
      <div class="rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm overflow-hidden">
        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs">
            <thead>
              <tr class="bg-[#080d17] border-b border-slate-800 text-slate-400 text-[11px] font-semibold tracking-wider">
                <th class="py-3.5 px-4">Incident ID</th>
                <th class="py-3.5 px-4">Threat Summary &amp; Root Hypothesis</th>
                <th class="py-3.5 px-4">Endpoint</th>
                <th class="py-3.5 px-4">Severity</th>
                <th class="py-3.5 px-4 text-center">Risk Score</th>
                <th class="py-3.5 px-4 text-center">Correlated Events</th>
                <th class="py-3.5 px-4">Observed Time</th>
                <th class="py-3.5 px-4">Status</th>
                <th class="py-3.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-800/60 font-sans">
              <tr 
                *ngFor="let inc of filteredIncidents()" 
                (click)="openInvestigation(inc.id)"
                class="hover:bg-slate-800/40 transition-colors cursor-pointer group">
                <td class="py-3.5 px-4 font-mono font-bold text-sky-400 group-hover:underline">
                  {{ inc.incidentNumber }}
                  <span *ngIf="inc.isSimulated" class="ml-1 text-[9px] uppercase px-1 py-0.2 rounded bg-purple-900/50 text-purple-300 border border-purple-700/50">
                    SIM
                  </span>
                </td>
                <td class="py-3.5 px-4 max-w-sm">
                  <div class="font-semibold text-slate-100 group-hover:text-sky-200 transition-colors">{{ inc.title }}</div>
                  <div class="text-[11px] text-slate-400 line-clamp-1 mt-0.5">{{ inc.description }}</div>
                </td>
                <td class="py-3.5 px-4 font-mono text-slate-300">{{ inc.hostname }}</td>
                <td class="py-3.5 px-4 font-mono">
                  <span 
                    class="px-2 py-0.5 rounded text-[10px] font-semibold"
                    [ngClass]="inc.severity === 'Critical' ? 'bg-red-500/20 text-red-300 border border-red-500/30' : 'bg-amber-500/20 text-amber-300 border border-amber-500/30'">
                    {{ inc.severity }}
                  </span>
                </td>
                <td class="py-3.5 px-4 text-center font-mono font-bold" [ngClass]="inc.riskScore >= 80 ? 'text-red-400' : 'text-amber-400'">
                  {{ inc.riskScore }}
                </td>
                <td class="py-3.5 px-4 text-center font-mono">
                  <span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-300 text-[11px]">
                    {{ inc.correlatedEventIds.length }}
                  </span>
                </td>
                <td class="py-3.5 px-4 font-mono text-slate-400 text-[11px] whitespace-nowrap">{{ inc.firstObserved }}</td>
                <td class="py-3.5 px-4" (click)="$event.stopPropagation()">
                  <select 
                    [ngModel]="inc.status"
                    (ngModelChange)="onStatusChange(inc.id, $event)"
                    class="bg-[#070b14] border border-[#1e2d47] rounded px-2 py-1 text-[11px] font-semibold text-slate-200 cursor-pointer focus:outline-none"
                    [ngClass]="{
                      'text-sky-400 border-sky-500/40': inc.status === 'Investigating',
                      'text-amber-400 border-amber-500/40': inc.status === 'New',
                      'text-emerald-400 border-emerald-500/40': inc.status === 'Contained' || inc.status === 'Resolved'
                    }">
                    <option value="New">New</option>
                    <option value="Investigating">Investigating</option>
                    <option value="Contained">Contained</option>
                    <option value="Resolved">Resolved</option>
                    <option value="False Positive">False Positive</option>
                  </select>
                </td>
                <td class="py-3.5 px-4 text-right">
                  <a 
                    [routerLink]="['/investigations', inc.id]"
                    class="px-2.5 py-1 rounded-lg bg-sky-600/20 hover:bg-sky-600/40 text-sky-300 border border-sky-500/30 text-xs font-semibold inline-flex items-center gap-1 transition-colors">
                    <span>Investigate</span>
                    <app-icon name="chevron-right" [size]="12"></app-icon>
                  </a>
                </td>
              </tr>

              <tr *ngIf="filteredIncidents().length === 0">
                <td colspan="9" class="py-12 text-center text-slate-400 text-xs">
                  <app-icon name="shield-check" [size]="24" classNames="mx-auto mb-2 text-emerald-400"></app-icon>
                  No incidents match the selected query. All systems normal.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `
})
export class IncidentsComponent {
  state = inject(SecurityStateService);
  router = inject(Router);

  searchQuery = '';
  statusFilter = 'ALL';
  severityFilter = 'ALL';
  sortBy = 'riskDesc';

  totalIncidents = computed(() => this.state.incidents().length);
  investigatingCount = computed(() => this.state.incidents().filter(i => i.status === 'Investigating').length);
  newCount = computed(() => this.state.incidents().filter(i => i.status === 'New').length);
  resolvedCount = computed(() => this.state.incidents().filter(i => i.status === 'Resolved' || i.status === 'Contained').length);

  filteredIncidents = computed(() => {
    let list = this.state.incidents();
    const q = this.searchQuery.toLowerCase().trim();

    if (q) {
      list = list.filter(i => 
        i.title.toLowerCase().includes(q) ||
        i.incidentNumber.toLowerCase().includes(q) ||
        i.hostname.toLowerCase().includes(q) ||
        i.analystAssigned.toLowerCase().includes(q) ||
        i.description.toLowerCase().includes(q)
      );
    }

    if (this.statusFilter !== 'ALL') {
      list = list.filter(i => i.status === this.statusFilter);
    }

    if (this.severityFilter !== 'ALL') {
      list = list.filter(i => i.severity === this.severityFilter);
    }

    // Sort
    list = [...list].sort((a, b) => {
      if (this.sortBy === 'riskDesc') return b.riskScore - a.riskScore;
      if (this.sortBy === 'eventsDesc') return b.correlatedEventIds.length - a.correlatedEventIds.length;
      return b.firstObserved.localeCompare(a.firstObserved);
    });

    return list;
  });

  openInvestigation(id: string): void {
    this.router.navigate(['/investigations', id]);
  }

  onStatusChange(incidentId: string, newStatus: IncidentStatus): void {
    this.state.updateIncidentStatus(incidentId, newStatus);
  }
}
