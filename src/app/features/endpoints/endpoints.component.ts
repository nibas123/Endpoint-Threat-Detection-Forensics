import { Component, inject, computed, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule, Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { Endpoint, EndpointStatus } from '../../core/models/security.models';

@Component({
  selector: 'app-endpoints',
  standalone: true,
  imports: [CommonModule, RouterModule, FormsModule, IconComponent],
  template: `
    <div class="space-y-6">
      <!-- Page Header -->
      <div class="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#1a2538] pb-4">
        <div>
          <h1 class="text-xl font-bold text-slate-100 tracking-tight flex items-center gap-2.5">
            <app-icon name="monitor" [size]="22" classNames="text-sky-400"></app-icon>
            Monitored Windows Endpoints
          </h1>
          <p class="text-xs text-slate-400 mt-1">
            Enterprise fleet telemetry, Sysmon agent health, and continuous endpoint threat scoring.
          </p>
        </div>

        <div class="flex items-center gap-2.5">
          <button 
            (click)="triggerAgentHeartbeatScan()"
            class="px-3.5 py-1.5 rounded-lg bg-[#0e1626] hover:bg-[#152238] border border-[#1e2d47] text-slate-200 text-xs font-medium flex items-center gap-2 transition-colors">
            <app-icon name="refresh-cw" [size]="13" classNames="text-sky-400"></app-icon>
            <span>Poll Agent Fleet</span>
          </button>
        </div>
      </div>

      <!-- Quick Summary Metric Bar -->
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Total Enrolled</span>
            <div class="text-xl font-bold font-mono text-slate-100 mt-0.5">{{ state.totalEndpoints() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-slate-800 text-slate-300">
            <app-icon name="server" [size]="16"></app-icon>
          </div>
        </div>

        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Agents Online</span>
            <div class="text-xl font-bold font-mono text-emerald-400 mt-0.5">{{ state.onlineEndpoints() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-emerald-950/60 text-emerald-400 border border-emerald-800/40">
            <app-icon name="shield-check" [size]="16"></app-icon>
          </div>
        </div>

        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Endpoints At Risk</span>
            <div class="text-xl font-bold font-mono text-red-400 mt-0.5">
              {{ atRiskCount() }}
            </div>
          </div>
          <div class="p-2 rounded-lg bg-red-950/60 text-red-400 border border-red-800/40">
            <app-icon name="shield-alert" [size]="16"></app-icon>
          </div>
        </div>

        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Under Investigation</span>
            <div class="text-xl font-bold font-mono text-amber-400 mt-0.5">
              {{ underInvestigationCount() }}
            </div>
          </div>
          <div class="p-2 rounded-lg bg-amber-950/60 text-amber-400 border border-amber-800/40">
            <app-icon name="alert-triangle" [size]="16"></app-icon>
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
            placeholder="Search hostname, IP, user, or OS..."
            class="w-full pl-9 pr-3 py-1.5 bg-[#070b14] border border-[#1e2d47] focus:border-sky-500 rounded-lg text-xs text-slate-200 placeholder-slate-400 focus:outline-none">
        </div>

        <!-- Filter Dropdowns & Sorting -->
        <div class="flex flex-wrap items-center gap-2.5 text-xs">
          <!-- Status Filter -->
          <div class="flex items-center gap-1.5 bg-[#070b14] px-2.5 py-1 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400">Status:</span>
            <select 
              [(ngModel)]="statusFilter"
              class="bg-transparent text-slate-200 focus:outline-none cursor-pointer">
              <option value="ALL">All Statuses</option>
              <option value="Online">Online</option>
              <option value="At Risk">At Risk</option>
              <option value="Under Investigation">Under Investigation</option>
              <option value="Offline">Offline</option>
            </select>
          </div>

          <!-- Risk Filter -->
          <div class="flex items-center gap-1.5 bg-[#070b14] px-2.5 py-1 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400">Risk:</span>
            <select 
              [(ngModel)]="riskFilter"
              class="bg-transparent text-slate-200 focus:outline-none cursor-pointer">
              <option value="ALL">All Risk Scores</option>
              <option value="HIGH">High Risk (≥70)</option>
              <option value="MEDIUM">Medium (30-69)</option>
              <option value="LOW">Low Risk (&lt;30)</option>
            </select>
          </div>

          <!-- Sort Order -->
          <div class="flex items-center gap-1.5 bg-[#070b14] px-2.5 py-1 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400">Sort By:</span>
            <select 
              [(ngModel)]="sortBy"
              class="bg-transparent text-slate-200 focus:outline-none cursor-pointer">
              <option value="riskDesc">Risk: High to Low</option>
              <option value="riskAsc">Risk: Low to High</option>
              <option value="hostname">Hostname (A-Z)</option>
              <option value="incidents">Active Incidents</option>
            </select>
          </div>
        </div>
      </div>

      <!-- Endpoints Data Table -->
      <div class="rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm overflow-hidden">
        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs">
            <thead>
              <tr class="bg-[#080d17] border-b border-slate-800 text-slate-400 text-[11px] font-semibold tracking-wider">
                <th class="py-3.5 px-4">Hostname &amp; ID</th>
                <th class="py-3.5 px-4">IP Address</th>
                <th class="py-3.5 px-4">Operating System</th>
                <th class="py-3.5 px-4">Active User</th>
                <th class="py-3.5 px-4 text-center">Risk Score</th>
                <th class="py-3.5 px-4 text-center">Incidents</th>
                <th class="py-3.5 px-4">Last Heartbeat</th>
                <th class="py-3.5 px-4 text-right">Agent Status</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-800/60 font-sans">
              <tr 
                *ngFor="let ep of paginatedEndpoints()" 
                (click)="navigateToEndpoint(ep.id)"
                class="hover:bg-slate-800/40 transition-colors cursor-pointer group">
                <td class="py-3 px-4">
                  <div class="font-mono font-semibold text-slate-100 group-hover:text-sky-300 flex items-center gap-2">
                    <app-icon name="monitor" [size]="14" classNames="text-slate-400"></app-icon>
                    <span>{{ ep.hostname }}</span>
                  </div>
                  <div class="font-mono text-[10px] text-slate-400 mt-0.5">{{ ep.id }}</div>
                </td>
                <td class="py-3 px-4 font-mono text-slate-300">{{ ep.ipAddress }}</td>
                <td class="py-3 px-4 text-slate-300 truncate max-w-[160px]">{{ ep.os }}</td>
                <td class="py-3 px-4 font-mono text-slate-400 text-[11px]">{{ ep.loggedInUser }}</td>
                <td class="py-3 px-4 text-center font-mono">
                  <span 
                    class="px-2 py-0.5 rounded text-[11px] font-bold"
                    [ngClass]="ep.riskScore >= 70 ? 'bg-red-500/20 text-red-300 border border-red-500/30' : (ep.riskScore >= 30 ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30' : 'bg-slate-800 text-slate-300 border border-slate-700/40')">
                    {{ ep.riskScore }}
                  </span>
                </td>
                <td class="py-3 px-4 text-center font-mono">
                  <span 
                    *ngIf="ep.activeIncidentsCount > 0"
                    class="px-2 py-0.5 rounded text-[10px] font-bold bg-red-500/20 text-red-300 border border-red-500/40">
                    {{ ep.activeIncidentsCount }} active
                  </span>
                  <span *ngIf="ep.activeIncidentsCount === 0" class="text-slate-400 text-[11px]">
                    0
                  </span>
                </td>
                <td class="py-3 px-4 font-mono text-[11px] text-slate-400">{{ ep.lastHeartbeat }}</td>
                <td class="py-3 px-4 text-right">
                  <span 
                    class="px-2.5 py-1 rounded-full text-[10px] font-semibold"
                    [ngClass]="{
                      'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20': ep.agentStatus === 'Online',
                      'bg-red-500/10 text-red-400 border border-red-500/20': ep.agentStatus === 'At Risk',
                      'bg-amber-500/10 text-amber-400 border border-amber-500/20': ep.agentStatus === 'Under Investigation',
                      'bg-slate-800 text-slate-400': ep.agentStatus === 'Offline'
                    }">
                    {{ ep.agentStatus }}
                  </span>
                </td>
              </tr>

              <tr *ngIf="paginatedEndpoints().length === 0">
                <td colspan="8" class="py-12 text-center text-slate-400 text-xs">
                  <app-icon name="search" [size]="24" classNames="mx-auto mb-2 text-slate-400"></app-icon>
                  No endpoints match the selected filter criteria.
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- Pagination Controls -->
        <div class="px-4 py-3 bg-[#080d17] border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
          <div>
            Showing {{ ((currentPage - 1) * pageSize) + 1 }} to {{ Math.min(currentPage * pageSize, filteredEndpoints().length) }} of {{ filteredEndpoints().length }} endpoints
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
    </div>
  `
})
export class EndpointsComponent {
  state = inject(SecurityStateService);
  router = inject(Router);
  Math = Math;

  searchQuery = '';
  statusFilter = 'ALL';
  riskFilter = 'ALL';
  sortBy = 'riskDesc';

  currentPage = 1;
  pageSize = 8;

  atRiskCount = computed(() => this.state.endpoints().filter(e => e.agentStatus === 'At Risk').length);
  underInvestigationCount = computed(() => this.state.endpoints().filter(e => e.agentStatus === 'Under Investigation').length);

  filteredEndpoints = computed(() => {
    let list = this.state.endpoints();
    const q = this.searchQuery.toLowerCase().trim();

    if (q) {
      list = list.filter(e => 
        e.hostname.toLowerCase().includes(q) ||
        e.ipAddress.toLowerCase().includes(q) ||
        e.loggedInUser.toLowerCase().includes(q) ||
        e.os.toLowerCase().includes(q) ||
        e.id.toLowerCase().includes(q)
      );
    }

    if (this.statusFilter !== 'ALL') {
      list = list.filter(e => e.agentStatus === this.statusFilter);
    }

    if (this.riskFilter === 'HIGH') {
      list = list.filter(e => e.riskScore >= 70);
    } else if (this.riskFilter === 'MEDIUM') {
      list = list.filter(e => e.riskScore >= 30 && e.riskScore < 70);
    } else if (this.riskFilter === 'LOW') {
      list = list.filter(e => e.riskScore < 30);
    }

    // Sorting
    list = [...list].sort((a, b) => {
      if (this.sortBy === 'riskDesc') return b.riskScore - a.riskScore;
      if (this.sortBy === 'riskAsc') return a.riskScore - b.riskScore;
      if (this.sortBy === 'hostname') return a.hostname.localeCompare(b.hostname);
      if (this.sortBy === 'incidents') return b.activeIncidentsCount - a.activeIncidentsCount;
      return 0;
    });

    return list;
  });

  totalPages = computed(() => Math.ceil(this.filteredEndpoints().length / this.pageSize) || 1);

  paginatedEndpoints = computed(() => {
    const start = (this.currentPage - 1) * this.pageSize;
    return this.filteredEndpoints().slice(start, start + this.pageSize);
  });

  navigateToEndpoint(id: string): void {
    this.router.navigate(['/endpoints', id]);
  }

  triggerAgentHeartbeatScan(): void {
    this.state.showToast('Fleet Polled', 'Heartbeat broadcast sent to 24 Sysmon agents.', 'info');
  }
}
