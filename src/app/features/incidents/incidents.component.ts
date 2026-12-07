import { Component, inject, computed, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule, Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { SeverityBadgeComponent } from '../../shared/components/ui/severity-badge.component';
import { EmptyStateComponent } from '../../shared/components/ui/empty-state.component';
import { SearchFieldComponent } from '../../shared/components/ui/search-field.component';
import { IncidentStatus } from '../../core/models/security.models';
import { formatCompactTimestamp } from '../../shared/utils/formatters';

@Component({
  selector: 'app-incidents',
  standalone: true,
  imports: [
    CommonModule,
    RouterModule,
    FormsModule,
    IconComponent,
    SeverityBadgeComponent,
    EmptyStateComponent,
    SearchFieldComponent
  ],
  template: `
    <div class="space-y-5">
      <!-- Page Header -->
      <div class="flex flex-col sm:flex-row sm:items-end justify-between gap-3 pb-4 border-b border-line">
        <div>
          <h1 class="text-[22px] font-semibold text-ink-primary tracking-tight leading-tight">
            Incidents
          </h1>
          <p class="text-[13px] text-ink-secondary mt-1">
            Correlated multi-stage security incidents reconstructed from Windows telemetry and Sigma hits.
          </p>
        </div>

        <div class="text-xs font-mono text-ink-secondary">
          <strong style="color: var(--sev-critical-text);">{{ state.criticalIncidentsCount() }} Critical</strong>
          <span class="mx-1.5 text-ink-muted">/</span>
          <span>{{ state.activeThreatsCount() }} Active</span>
        </div>
      </div>

      <!-- Compact Summary Strip -->
      <div class="argus-panel grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-line">
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Total Incidents</span>
          <span class="text-sm font-semibold font-mono text-ink-primary tabular-nums">{{ totalIncidents() }}</span>
        </div>
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Investigating</span>
          <span class="text-sm font-semibold font-mono text-accent-text tabular-nums">{{ investigatingCount() }}</span>
        </div>
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">New / Triage</span>
          <span class="text-sm font-semibold font-mono tabular-nums" style="color: var(--sev-medium-text);">{{ newCount() }}</span>
        </div>
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Contained / Resolved</span>
          <span class="text-sm font-semibold font-mono tabular-nums" style="color: var(--sev-healthy-text);">{{ resolvedCount() }}</span>
        </div>
      </div>

      <!-- Filter Toolbar -->
      <div class="argus-panel p-2.5 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-2.5">
        <div class="flex-1 max-w-sm">
          <app-search-field
            [value]="searchQuery()"
            (valueChange)="searchQuery.set($event)"
            placeholder="Search incident ID, title, endpoint, or analyst...">
          </app-search-field>
        </div>

        <div class="flex flex-wrap items-center gap-2 text-xs">
          <select
            [ngModel]="statusFilter()"
            (ngModelChange)="statusFilter.set($event)"
            aria-label="Filter by incident status"
            class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
            <option value="ALL">Status: All</option>
            <option value="New">New</option>
            <option value="Investigating">Investigating</option>
            <option value="Contained">Contained</option>
            <option value="Resolved">Resolved</option>
            <option value="False Positive">False Positive</option>
          </select>

          <select
            [ngModel]="severityFilter()"
            (ngModelChange)="severityFilter.set($event)"
            aria-label="Filter by severity"
            class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
            <option value="ALL">Severity: All</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>

          <select
            [ngModel]="sortBy()"
            (ngModelChange)="sortBy.set($event)"
            aria-label="Sort incidents"
            class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
            <option value="riskDesc">Sort: Risk Score</option>
            <option value="timeDesc">Sort: Recently Detected</option>
            <option value="eventsDesc">Sort: Correlated Events</option>
          </select>

          <button
            *ngIf="searchQuery() || statusFilter() !== 'ALL' || severityFilter() !== 'ALL'"
            type="button"
            (click)="resetFilters()"
            class="px-2.5 py-1.5 rounded border border-line bg-surface-secondary hover:bg-surface-hover text-xs text-ink-secondary hover:text-ink-primary transition-colors">
            Reset
          </button>
        </div>
      </div>

      <!-- Incidents Data Grid -->
      <div class="argus-table-wrap">
        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr>
                <th class="argus-th">Incident ID</th>
                <th class="argus-th">Incident Title</th>
                <th class="argus-th">Endpoint</th>
                <th class="argus-th">Severity</th>
                <th class="argus-th text-center">Events</th>
                <th class="argus-th hidden xl:table-cell">First Detected</th>
                <th class="argus-th">Last Activity</th>
                <th class="argus-th">Status</th>
                <th class="argus-th text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              <tr
                *ngFor="let inc of filteredIncidents()"
                (click)="openInvestigation(inc.id)"
                class="argus-tr cursor-pointer">
                <td class="argus-td font-mono text-xs font-semibold text-accent-text whitespace-nowrap">
                  <span>{{ inc.incidentNumber }}</span>
                  <span
                    *ngIf="inc.isSimulated"
                    class="ml-1.5 px-1.5 py-0.2 rounded text-[9.5px] font-mono bg-accent-soft border border-accent-border text-accent-text">
                    SIM
                  </span>
                </td>
                <td class="argus-td min-w-[200px] max-w-[300px]">
                  <div class="text-xs font-medium text-ink-primary truncate">{{ inc.title }}</div>
                  <div class="text-[11px] text-ink-secondary truncate mt-0.5">{{ inc.description }}</div>
                </td>
                <td class="argus-td font-mono text-xs text-ink-primary whitespace-nowrap">{{ inc.hostname }}</td>
                <td class="argus-td">
                  <app-severity-badge [severity]="inc.severity"></app-severity-badge>
                </td>
                <td class="argus-td text-center font-mono text-xs font-semibold tabular-nums">
                  {{ inc.correlatedEventIds.length }}
                </td>
                <td class="argus-td hidden xl:table-cell font-mono text-[11px] text-ink-secondary whitespace-nowrap" [title]="inc.firstObserved">{{ formatTimestamp(inc.firstObserved) }}</td>
                <td class="argus-td font-mono text-[11px] text-ink-secondary whitespace-nowrap" [title]="inc.lastObserved">{{ formatTimestamp(inc.lastObserved) }}</td>
                <td class="argus-td" (click)="$event.stopPropagation()">
                  <select
                    [ngModel]="inc.status"
                    (ngModelChange)="onStatusChange(inc.id, $event)"
                    aria-label="Change incident status"
                    class="argus-input px-2 py-1 text-[11px] font-medium cursor-pointer">
                    <option value="New">New</option>
                    <option value="Investigating">Investigating</option>
                    <option value="Contained">Contained</option>
                    <option value="Resolved">Resolved</option>
                    <option value="False Positive">False Positive</option>
                  </select>
                </td>
                <td class="argus-td text-right">
                  <a
                    [routerLink]="['/investigations', inc.id]"
                    (click)="$event.stopPropagation()"
                    class="inline-flex items-center gap-1 px-2 py-1 rounded border border-line bg-surface hover:bg-surface-hover text-xs font-medium text-ink-primary transition-colors">
                    <span>Inspect</span>
                    <app-icon name="chevron-right" [size]="12"></app-icon>
                  </a>
                </td>
              </tr>

              <tr *ngIf="filteredIncidents().length === 0">
                <td colspan="9">
                  <app-empty-state
                    icon="shield-check"
                    title="No matching incidents"
                    description="No correlated incidents match the current filters."
                    actionLabel="Clear filters"
                    (action)="resetFilters()">
                  </app-empty-state>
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

  searchQuery = signal<string>('');
  statusFilter = signal<string>('ALL');
  severityFilter = signal<string>('ALL');
  sortBy = signal<string>('riskDesc');

  totalIncidents = computed(() => this.state.incidents().length);
  investigatingCount = computed(() => this.state.incidents().filter(i => i.status === 'Investigating').length);
  newCount = computed(() => this.state.incidents().filter(i => i.status === 'New').length);
  resolvedCount = computed(() => this.state.incidents().filter(i => i.status === 'Resolved' || i.status === 'Contained').length);

  filteredIncidents = computed(() => {
    let list = this.state.incidents();
    const q = this.searchQuery().toLowerCase().trim();

    if (q) {
      list = list.filter(
        i =>
          i.title.toLowerCase().includes(q) ||
          i.incidentNumber.toLowerCase().includes(q) ||
          i.hostname.toLowerCase().includes(q) ||
          i.analystAssigned.toLowerCase().includes(q) ||
          i.description.toLowerCase().includes(q)
      );
    }

    if (this.statusFilter() !== 'ALL') {
      list = list.filter(i => i.status === this.statusFilter());
    }

    if (this.severityFilter() !== 'ALL') {
      list = list.filter(i => i.severity === this.severityFilter());
    }

    const s = this.sortBy();
    list = [...list].sort((a, b) => {
      if (s === 'riskDesc') return b.riskScore - a.riskScore;
      if (s === 'eventsDesc') return b.correlatedEventIds.length - a.correlatedEventIds.length;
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

  resetFilters(): void {
    this.searchQuery.set('');
    this.statusFilter.set('ALL');
    this.severityFilter.set('ALL');
  }

  formatTimestamp = formatCompactTimestamp;
}
