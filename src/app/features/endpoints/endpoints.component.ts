import { Component, inject, computed, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule, Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { StatusBadgeComponent } from '../../shared/components/ui/status-badge.component';
import { PaginationComponent } from '../../shared/components/ui/pagination.component';
import { EmptyStateComponent } from '../../shared/components/ui/empty-state.component';
import { SearchFieldComponent } from '../../shared/components/ui/search-field.component';
import { Endpoint } from '../../core/models/security.models';
import { formatOsShort } from '../../shared/utils/formatters';

@Component({
  selector: 'app-endpoints',
  standalone: true,
  imports: [
    CommonModule,
    RouterModule,
    FormsModule,
    IconComponent,
    StatusBadgeComponent,
    PaginationComponent,
    EmptyStateComponent,
    SearchFieldComponent
  ],
  template: `
    <div class="space-y-5">
      <!-- Page Header -->
      <div class="flex flex-col sm:flex-row sm:items-end justify-between gap-3 pb-4 border-b border-line">
        <div>
          <h1 class="text-[22px] font-semibold text-ink-primary tracking-tight leading-tight">
            Endpoints
          </h1>
          <p class="text-[13px] text-ink-secondary mt-1">
            Windows 10 and Windows 11 fleet inventory, Sysmon sensor health, and risk posture.
          </p>
        </div>

        <button
          type="button"
          (click)="triggerAgentHeartbeatScan()"
          class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-surface hover:bg-surface-hover border border-line text-ink-primary text-xs font-medium transition-colors self-start sm:self-auto">
          <app-icon name="refresh-cw" [size]="13" classNames="text-ink-secondary"></app-icon>
          <span>Poll Agent Fleet</span>
        </button>
      </div>

      <!-- Compact Summary Strip -->
      <div class="argus-panel grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-line">
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Total Enrolled</span>
          <span class="text-sm font-semibold font-mono text-ink-primary tabular-nums">{{ state.totalEndpoints() }}</span>
        </div>
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Online</span>
          <span class="text-sm font-semibold font-mono tabular-nums" style="color: var(--sev-healthy-text);">{{ state.onlineEndpoints() }}</span>
        </div>
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">At Risk</span>
          <span class="text-sm font-semibold font-mono tabular-nums" style="color: var(--sev-critical-text);">{{ atRiskCount() }}</span>
        </div>
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Under Investigation</span>
          <span class="text-sm font-semibold font-mono tabular-nums" style="color: var(--sev-medium-text);">{{ underInvestigationCount() }}</span>
        </div>
      </div>

      <!-- Integrated Filter & Search Toolbar -->
      <div class="argus-panel p-2.5 flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-2.5">
        <div class="flex-1 max-w-sm">
          <app-search-field
            [value]="searchQuery()"
            (valueChange)="onSearchChange($event)"
            placeholder="Filter hostname, ID, IP, user, or OS...">
          </app-search-field>
        </div>

        <div class="flex flex-wrap items-center gap-2 text-xs">
          <select
            [ngModel]="statusFilter()"
            (ngModelChange)="onStatusFilter($event)"
            aria-label="Filter by agent status"
            class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
            <option value="ALL">Status: All</option>
            <option value="Online">Status: Online</option>
            <option value="At Risk">Status: At Risk</option>
            <option value="Under Investigation">Status: Under Investigation</option>
            <option value="Offline">Status: Offline</option>
          </select>

          <select
            [ngModel]="riskFilter()"
            (ngModelChange)="onRiskFilter($event)"
            aria-label="Filter by risk level"
            class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
            <option value="ALL">Risk: All Levels</option>
            <option value="HIGH">Risk: High (&ge;70)</option>
            <option value="MEDIUM">Risk: Medium (30&ndash;69)</option>
            <option value="LOW">Risk: Low (&lt;30)</option>
          </select>

          <select
            [ngModel]="sortBy()"
            (ngModelChange)="sortBy.set($event)"
            aria-label="Sort endpoints"
            class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
            <option value="riskDesc">Sort: Risk (High &rarr; Low)</option>
            <option value="riskAsc">Sort: Risk (Low &rarr; High)</option>
            <option value="hostname">Sort: Hostname (A&ndash;Z)</option>
            <option value="incidents">Sort: Active Incidents</option>
          </select>

          <button
            *ngIf="searchQuery() || statusFilter() !== 'ALL' || riskFilter() !== 'ALL'"
            type="button"
            (click)="resetFilters()"
            class="px-2.5 py-1.5 rounded border border-line bg-surface-secondary hover:bg-surface-hover text-xs text-ink-secondary hover:text-ink-primary transition-colors">
            Reset
          </button>
        </div>
      </div>

      <!-- Enterprise Data Grid -->
      <div class="argus-table-wrap">
        <div class="overflow-x-auto max-h-[600px]">
          <table class="w-full text-left border-collapse">
            <thead class="sticky top-0 z-10">
              <tr>
                <th class="argus-th">Hostname</th>
                <th class="argus-th hidden xl:table-cell">ID</th>
                <th class="argus-th">IP Address</th>
                <th class="argus-th">Operating System</th>
                <th class="argus-th">User</th>
                <th class="argus-th text-center">Risk</th>
                <th class="argus-th text-center">Inc.</th>
                <th class="argus-th">Heartbeat</th>
                <th class="argus-th text-right">Status</th>
              </tr>
            </thead>
            <tbody>
              <tr
                *ngFor="let ep of paginatedEndpoints()"
                [attr.data-selected]="selectedEndpointId() === ep.id"
                (click)="selectAndNavigate(ep)"
                class="argus-tr cursor-pointer">
                <td class="argus-td font-mono text-xs font-semibold text-ink-primary whitespace-nowrap">
                  <div class="flex items-center gap-1.5">
                    <app-icon name="monitor" [size]="13" classNames="text-ink-muted shrink-0"></app-icon>
                    <span>{{ ep.hostname }}</span>
                  </div>
                </td>
                <td class="argus-td hidden xl:table-cell font-mono text-[11px] text-ink-secondary whitespace-nowrap">{{ ep.id }}</td>
                <td class="argus-td font-mono text-xs text-ink-secondary whitespace-nowrap">{{ ep.ipAddress }}</td>
                <td class="argus-td text-xs text-ink-secondary whitespace-nowrap" [title]="ep.os">{{ formatOsShort(ep.os) }}</td>
                <td class="argus-td font-mono text-[11px] text-ink-secondary whitespace-nowrap">{{ ep.loggedInUser }}</td>
                <td class="argus-td text-center font-mono text-xs font-semibold tabular-nums" [style.color]="riskColor(ep.riskScore)">
                  {{ ep.riskScore }}
                </td>
                <td class="argus-td text-center font-mono text-xs tabular-nums">
                  <span
                    *ngIf="ep.activeIncidentsCount > 0"
                    class="font-semibold"
                    style="color: var(--sev-critical-text);">
                    {{ ep.activeIncidentsCount }}
                  </span>
                  <span *ngIf="ep.activeIncidentsCount === 0" class="text-ink-muted">0</span>
                </td>
                <td class="argus-td font-mono text-[11px] text-ink-secondary whitespace-nowrap">{{ ep.lastHeartbeat }}</td>
                <td class="argus-td text-right">
                  <app-status-badge [status]="ep.agentStatus"></app-status-badge>
                </td>
              </tr>

              <tr *ngIf="paginatedEndpoints().length === 0">
                <td colspan="9">
                  <app-empty-state
                    icon="monitor"
                    title="No endpoints match your filters"
                    description="Try adjusting your hostname query, agent status, or risk score threshold."
                    actionLabel="Clear filters"
                    (action)="resetFilters()">
                  </app-empty-state>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <app-pagination
          [currentPage]="currentPage()"
          [pageSize]="pageSize"
          [totalItems]="filteredEndpoints().length"
          itemLabel="endpoints"
          (pageChange)="currentPage.set($event)">
        </app-pagination>
      </div>
    </div>
  `
})
export class EndpointsComponent {
  state = inject(SecurityStateService);
  router = inject(Router);

  searchQuery = signal<string>('');
  statusFilter = signal<string>('ALL');
  riskFilter = signal<string>('ALL');
  sortBy = signal<string>('riskDesc');
  selectedEndpointId = signal<string | null>(null);

  currentPage = signal<number>(1);
  pageSize = 8;

  atRiskCount = computed(() => this.state.endpoints().filter(e => e.agentStatus === 'At Risk').length);
  underInvestigationCount = computed(() => this.state.endpoints().filter(e => e.agentStatus === 'Under Investigation').length);

  filteredEndpoints = computed(() => {
    let list = this.state.endpoints();
    const q = this.searchQuery().toLowerCase().trim();

    if (q) {
      list = list.filter(
        e =>
          e.hostname.toLowerCase().includes(q) ||
          e.ipAddress.toLowerCase().includes(q) ||
          e.loggedInUser.toLowerCase().includes(q) ||
          e.os.toLowerCase().includes(q) ||
          e.id.toLowerCase().includes(q)
      );
    }

    if (this.statusFilter() !== 'ALL') {
      list = list.filter(e => e.agentStatus === this.statusFilter());
    }

    if (this.riskFilter() === 'HIGH') {
      list = list.filter(e => e.riskScore >= 70);
    } else if (this.riskFilter() === 'MEDIUM') {
      list = list.filter(e => e.riskScore >= 30 && e.riskScore < 70);
    } else if (this.riskFilter() === 'LOW') {
      list = list.filter(e => e.riskScore < 30);
    }

    const s = this.sortBy();
    list = [...list].sort((a, b) => {
      if (s === 'riskDesc') return b.riskScore - a.riskScore;
      if (s === 'riskAsc') return a.riskScore - b.riskScore;
      if (s === 'hostname') return a.hostname.localeCompare(b.hostname);
      if (s === 'incidents') return b.activeIncidentsCount - a.activeIncidentsCount;
      return 0;
    });

    return list;
  });

  paginatedEndpoints = computed(() => {
    const start = (this.currentPage() - 1) * this.pageSize;
    return this.filteredEndpoints().slice(start, start + this.pageSize);
  });

  onSearchChange(v: string): void {
    this.searchQuery.set(v);
    this.currentPage.set(1);
  }

  onStatusFilter(v: string): void {
    this.statusFilter.set(v);
    this.currentPage.set(1);
  }

  onRiskFilter(v: string): void {
    this.riskFilter.set(v);
    this.currentPage.set(1);
  }

  resetFilters(): void {
    this.searchQuery.set('');
    this.statusFilter.set('ALL');
    this.riskFilter.set('ALL');
    this.currentPage.set(1);
  }

  selectAndNavigate(ep: Endpoint): void {
    this.selectedEndpointId.set(ep.id);
    this.router.navigate(['/endpoints', ep.id]);
  }

  riskColor(score: number): string {
    if (score >= 70) return 'var(--sev-critical-text)';
    if (score >= 30) return 'var(--sev-medium-text)';
    return 'var(--sev-healthy-text)';
  }

  triggerAgentHeartbeatScan(): void {
    this.state.showToast('Fleet Polled', `Heartbeat check dispatched to ${this.state.totalEndpoints()} Sysmon sensors.`, 'info');
  }

  formatOsShort = formatOsShort;
}
