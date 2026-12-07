import { Component, inject, computed, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { RouterModule } from '@angular/router';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { SeverityBadgeComponent } from '../../shared/components/ui/severity-badge.component';
import { PaginationComponent } from '../../shared/components/ui/pagination.component';
import { EmptyStateComponent } from '../../shared/components/ui/empty-state.component';
import { SidePanelComponent } from '../../shared/components/ui/side-panel.component';
import { CodeViewerComponent } from '../../shared/components/ui/code-viewer.component';
import { SearchFieldComponent } from '../../shared/components/ui/search-field.component';
import { SecurityEvent } from '../../core/models/security.models';
import { formatCompactTimestamp } from '../../shared/utils/formatters';

@Component({
  selector: 'app-events',
  standalone: true,
  imports: [
    CommonModule,
    FormsModule,
    RouterModule,
    IconComponent,
    SeverityBadgeComponent,
    PaginationComponent,
    EmptyStateComponent,
    SidePanelComponent,
    CodeViewerComponent,
    SearchFieldComponent
  ],
  template: `
    <div class="space-y-5">
      <!-- Page Header -->
      <div class="flex flex-col sm:flex-row sm:items-end justify-between gap-3 pb-4 border-b border-line">
        <div>
          <h1 class="text-[22px] font-semibold text-ink-primary tracking-tight leading-tight">
            Security Events
          </h1>
          <p class="text-[13px] text-ink-secondary mt-1">
            Simulated Windows Sysmon event stream, command-line audit records, and rule matches.
          </p>
        </div>

        <button
          type="button"
          (click)="exportEventJson()"
          class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-surface hover:bg-surface-hover border border-line text-ink-primary text-xs font-medium transition-colors self-start sm:self-auto">
          <app-icon name="download" [size]="13" classNames="text-ink-secondary"></app-icon>
          <span>Export JSON</span>
        </button>
      </div>

      <!-- Compact Filter Toolbar -->
      <div class="argus-panel p-2.5 flex flex-col xl:flex-row items-stretch xl:items-center justify-between gap-2.5">
        <div class="flex-1 min-w-[220px]">
          <app-search-field
            [value]="searchQuery()"
            (valueChange)="onSearchChange($event)"
            placeholder="Search process, command line, image path, user, or Sigma ID...">
          </app-search-field>
        </div>

        <div class="flex flex-wrap items-center gap-2 text-xs">
          <select
            [ngModel]="selectedEndpoint()"
            (ngModelChange)="onEndpointChange($event)"
            aria-label="Filter by endpoint"
            class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
            <option value="ALL">Endpoint: All</option>
            <option *ngFor="let ep of state.endpoints()" [value]="ep.hostname">{{ ep.hostname }}</option>
          </select>

          <select
            [ngModel]="selectedCategory()"
            (ngModelChange)="onCategoryChange($event)"
            aria-label="Filter by category"
            class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
            <option value="ALL">Category: All</option>
            <option value="Process Creation">Process Creation (ID 1)</option>
            <option value="Network Connection">Network Connection (ID 3)</option>
            <option value="File Creation">File Creation (ID 11)</option>
            <option value="Registry Modification">Registry Modification (ID 13)</option>
            <option value="Authentication">Authentication (ID 4624)</option>
            <option value="PowerShell Execution">PowerShell Execution</option>
          </select>

          <select
            [ngModel]="selectedSeverity()"
            (ngModelChange)="onSeverityChange($event)"
            aria-label="Filter by severity"
            class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
            <option value="ALL">Severity: All</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Informational">Informational</option>
          </select>

          <select
            [ngModel]="selectedDateRange()"
            (ngModelChange)="onDateRangeChange($event)"
            aria-label="Filter by date range"
            class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
            <option value="ALL">Window: All Time</option>
            <option value="TODAY">Window: Nov 26 (Latest)</option>
            <option value="PREVIOUS">Window: Prior Days</option>
          </select>

          <button
            *ngIf="hasActiveFilters()"
            type="button"
            (click)="resetFilters()"
            class="px-2.5 py-1.5 rounded border border-line bg-surface-secondary hover:bg-surface-hover text-xs text-ink-secondary hover:text-ink-primary transition-colors">
            Reset
          </button>
        </div>
      </div>

      <!-- Telemetry Event Grid -->
      <div class="argus-table-wrap">
        <div class="overflow-x-auto max-h-[600px]">
          <table class="w-full text-left border-collapse">
            <thead class="sticky top-0 z-10">
              <tr>
                <th class="argus-th">Timestamp</th>
                <th class="argus-th">Endpoint</th>
                <th class="argus-th">Event ID</th>
                <th class="argus-th">Category</th>
                <th class="argus-th">Process</th>
                <th class="argus-th hidden lg:table-cell">User</th>
                <th class="argus-th">Detection Status</th>
                <th class="argus-th text-right">Severity</th>
              </tr>
            </thead>
            <tbody>
              <tr
                *ngFor="let evt of paginatedEvents()"
                [attr.data-selected]="selectedEvent?.id === evt.id"
                (click)="openEventInspector(evt)"
                class="argus-tr cursor-pointer">
                <td class="argus-td font-mono text-[11px] text-ink-secondary whitespace-nowrap" [title]="evt.timestamp">{{ formatTimestamp(evt.timestamp) }}</td>
                <td class="argus-td font-mono text-xs font-semibold text-ink-primary whitespace-nowrap">{{ evt.hostname }}</td>
                <td class="argus-td font-mono text-xs text-accent-text whitespace-nowrap">{{ evt.eventId }}</td>
                <td class="argus-td">
                  <span class="px-1.5 py-0.5 rounded text-[11px] bg-surface-secondary border border-line text-ink-secondary whitespace-nowrap">
                    {{ evt.category }}
                  </span>
                </td>
                <td class="argus-td font-mono text-xs font-medium text-ink-primary whitespace-nowrap">{{ evt.processName }}</td>
                <td class="argus-td hidden lg:table-cell font-mono text-[11px] text-ink-secondary whitespace-nowrap">{{ evt.user }}</td>
                <td class="argus-td min-w-[180px] max-w-[260px]">
                  <div *ngIf="evt.associatedRuleId" class="flex items-center gap-1.5 truncate text-xs" [title]="evt.associatedRuleName || ''">
                    <span class="font-mono text-[11px] font-semibold text-accent-text shrink-0">{{ evt.associatedRuleId }}</span>
                    <span class="text-ink-secondary truncate">{{ evt.associatedRuleName }}</span>
                  </div>
                  <span *ngIf="!evt.associatedRuleId" class="text-[11px] text-ink-muted">Baseline</span>
                </td>
                <td class="argus-td text-right">
                  <app-severity-badge [severity]="evt.severity"></app-severity-badge>
                </td>
              </tr>

              <tr *ngIf="paginatedEvents().length === 0">
                <td colspan="8">
                  <app-empty-state
                    icon="terminal"
                    title="No security events match your query"
                    description="Adjust the category, severity, endpoint, or date window filters to inspect telemetry."
                    actionLabel="Reset filters"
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
          [totalItems]="filteredEvents().length"
          itemLabel="events"
          (pageChange)="currentPage.set($event)">
        </app-pagination>
      </div>

      <!-- Event Side Inspector Panel -->
      <app-side-panel
        [open]="!!selectedEvent"
        [title]="selectedEvent ? selectedEvent.processName + ' — Sysmon Event ' + selectedEvent.eventId : ''"
        [subtitle]="selectedEvent ? selectedEvent.hostname + ' · ' + selectedEvent.timestamp : ''"
        size="lg"
        (close)="selectedEvent = null">
        <ng-container *ngIf="selectedEvent as evt">
          <!-- Severity & Category Row -->
          <div class="flex flex-wrap items-center justify-between gap-2 pb-4 border-b border-line-subtle">
            <div class="flex items-center gap-2">
              <app-severity-badge [severity]="evt.severity"></app-severity-badge>
              <span class="px-2 py-0.5 rounded text-[11px] bg-surface-secondary border border-line text-ink-secondary">
                {{ evt.category }}
              </span>
              <span
                *ngIf="evt.isSimulated"
                class="px-2 py-0.5 rounded text-[10.5px] font-mono bg-accent-soft border border-accent-border text-accent-text">
                SIMULATED
              </span>
            </div>
            <a
              [routerLink]="['/endpoints', evt.endpointId]"
              (click)="selectedEvent = null"
              class="text-xs font-medium text-accent-text hover:underline inline-flex items-center gap-1">
              <span>Inspect host</span>
              <app-icon name="external-link" [size]="12"></app-icon>
            </a>
          </div>

          <!-- Technical Metadata -->
          <div class="argus-panel-secondary p-3.5">
            <dl class="grid grid-cols-2 gap-x-4 gap-y-2.5 text-xs">
              <div>
                <dt class="text-[11px] text-ink-secondary">Full Timestamp</dt>
                <dd class="font-mono text-ink-primary mt-0.5">{{ evt.timestamp }}</dd>
              </div>
              <div>
                <dt class="text-[11px] text-ink-secondary">Endpoint</dt>
                <dd class="font-mono font-semibold text-ink-primary mt-0.5">{{ evt.hostname }} ({{ evt.endpointId }})</dd>
              </div>
              <div>
                <dt class="text-[11px] text-ink-secondary">Process ID (PID)</dt>
                <dd class="font-mono text-ink-primary mt-0.5">{{ evt.processId }}</dd>
              </div>
              <div>
                <dt class="text-[11px] text-ink-secondary">Parent Process ID (PPID)</dt>
                <dd class="font-mono text-ink-primary mt-0.5">
                  {{ evt.parentProcessId || 'N/A' }}
                  <span *ngIf="evt.parentProcessName" class="text-ink-secondary">({{ evt.parentProcessName }})</span>
                </dd>
              </div>
              <div>
                <dt class="text-[11px] text-ink-secondary">User Context</dt>
                <dd class="font-mono text-ink-primary mt-0.5">{{ evt.user }}</dd>
              </div>
              <div>
                <dt class="text-[11px] text-ink-secondary">Event Record ID</dt>
                <dd class="font-mono text-ink-primary mt-0.5">{{ evt.id }} (Sysmon {{ evt.eventId }})</dd>
              </div>
            </dl>
          </div>

          <!-- Command Line -->
          <div class="space-y-1.5">
            <h4 class="text-xs font-semibold text-ink-primary">Command Line Arguments</h4>
            <app-code-viewer [code]="evt.commandLine" language="command" title="Command Line"></app-code-viewer>
          </div>

          <!-- Executable Image Path -->
          <div class="space-y-1.5">
            <h4 class="text-xs font-semibold text-ink-primary">Executable Path</h4>
            <app-code-viewer [code]="evt.imagePath" language="text" title="Image Path"></app-code-viewer>
          </div>

          <!-- Associated Detection Rule -->
          <div *ngIf="evt.associatedRuleName" class="argus-panel p-3.5 space-y-1.5">
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-semibold text-ink-primary">Associated Sigma Rule</span>
              <span class="font-mono text-[11px] font-semibold text-accent-text">{{ evt.associatedRuleId }}</span>
            </div>
            <div class="text-xs text-ink-secondary">{{ evt.associatedRuleName }}</div>
            <div *ngIf="evt.mitreTechniqueId" class="text-[11px] font-mono text-ink-secondary pt-1 border-t border-line-subtle">
              MITRE ATT&amp;CK: <strong class="text-ink-primary">{{ evt.mitreTechniqueId }}</strong> &middot; {{ evt.mitreTechniqueName }}
            </div>
          </div>
        </ng-container>

        <div panel-footer class="flex items-center justify-between">
          <a
            routerLink="/incidents"
            (click)="selectedEvent = null"
            class="text-xs font-medium text-accent-text hover:underline inline-flex items-center gap-1">
            <span>View correlated incidents</span>
            <app-icon name="chevron-right" [size]="13"></app-icon>
          </a>
          <button
            type="button"
            (click)="selectedEvent = null"
            class="px-3 py-1.5 rounded border border-line bg-surface hover:bg-surface-hover text-xs font-medium text-ink-primary transition-colors">
            Close
          </button>
        </div>
      </app-side-panel>
    </div>
  `
})
export class EventsComponent {
  state = inject(SecurityStateService);

  searchQuery = signal<string>('');
  selectedCategory = signal<string>('ALL');
  selectedSeverity = signal<string>('ALL');
  selectedEndpoint = signal<string>('ALL');
  selectedDateRange = signal<string>('ALL');

  currentPage = signal<number>(1);
  pageSize = 12;

  selectedEvent: SecurityEvent | null = null;

  filteredEvents = computed(() => {
    let list = this.state.events();
    const q = this.searchQuery().toLowerCase().trim();

    if (q) {
      list = list.filter(
        e =>
          e.commandLine.toLowerCase().includes(q) ||
          e.processName.toLowerCase().includes(q) ||
          e.hostname.toLowerCase().includes(q) ||
          e.imagePath.toLowerCase().includes(q) ||
          e.user.toLowerCase().includes(q) ||
          (e.associatedRuleId && e.associatedRuleId.toLowerCase().includes(q)) ||
          (e.associatedRuleName && e.associatedRuleName.toLowerCase().includes(q))
      );
    }

    if (this.selectedCategory() !== 'ALL') {
      list = list.filter(e => e.category === this.selectedCategory());
    }

    if (this.selectedSeverity() !== 'ALL') {
      list = list.filter(e => e.severity === this.selectedSeverity());
    }

    if (this.selectedEndpoint() !== 'ALL') {
      list = list.filter(e => e.hostname === this.selectedEndpoint());
    }

    if (this.selectedDateRange() === 'TODAY') {
      list = list.filter(e => e.timestamp.includes('2026-11-26') || e.timestamp.includes('2026-12'));
    } else if (this.selectedDateRange() === 'PREVIOUS') {
      list = list.filter(e => !e.timestamp.includes('2026-11-26'));
    }

    return list;
  });

  paginatedEvents = computed(() => {
    const start = (this.currentPage() - 1) * this.pageSize;
    return this.filteredEvents().slice(start, start + this.pageSize);
  });

  hasActiveFilters(): boolean {
    return (
      Boolean(this.searchQuery()) ||
      this.selectedCategory() !== 'ALL' ||
      this.selectedSeverity() !== 'ALL' ||
      this.selectedEndpoint() !== 'ALL' ||
      this.selectedDateRange() !== 'ALL'
    );
  }

  onSearchChange(v: string): void {
    this.searchQuery.set(v);
    this.currentPage.set(1);
  }

  onEndpointChange(v: string): void {
    this.selectedEndpoint.set(v);
    this.currentPage.set(1);
  }

  onCategoryChange(v: string): void {
    this.selectedCategory.set(v);
    this.currentPage.set(1);
  }

  onSeverityChange(v: string): void {
    this.selectedSeverity.set(v);
    this.currentPage.set(1);
  }

  onDateRangeChange(v: string): void {
    this.selectedDateRange.set(v);
    this.currentPage.set(1);
  }

  openEventInspector(evt: SecurityEvent): void {
    this.selectedEvent = evt;
  }

  resetFilters(): void {
    this.searchQuery.set('');
    this.selectedCategory.set('ALL');
    this.selectedSeverity.set('ALL');
    this.selectedEndpoint.set('ALL');
    this.selectedDateRange.set('ALL');
    this.currentPage.set(1);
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

  formatTimestamp = formatCompactTimestamp;
}
