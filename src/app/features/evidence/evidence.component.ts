import { Component, inject, computed, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { RouterModule } from '@angular/router';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { StatusBadgeComponent } from '../../shared/components/ui/status-badge.component';
import { EmptyStateComponent } from '../../shared/components/ui/empty-state.component';
import { SidePanelComponent } from '../../shared/components/ui/side-panel.component';
import { CodeViewerComponent } from '../../shared/components/ui/code-viewer.component';
import { SearchFieldComponent } from '../../shared/components/ui/search-field.component';
import { ForensicEvidence } from '../../core/models/security.models';
import { formatCompactTimestamp } from '../../shared/utils/formatters';

@Component({
  selector: 'app-evidence',
  standalone: true,
  imports: [
    CommonModule,
    FormsModule,
    RouterModule,
    IconComponent,
    StatusBadgeComponent,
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
            Forensic Evidence Vault
          </h1>
          <p class="text-[13px] text-ink-secondary mt-1">
            Digital evidence inventory, artifact metadata, and simulated integrity verification logs.
          </p>
        </div>

        <div
          class="inline-flex items-center gap-2 px-2.5 py-1.5 rounded-md border text-[11px] self-start sm:self-auto"
          style="color: var(--sev-medium-text); background-color: var(--sev-medium-bg); border-color: var(--sev-medium-border);">
          <app-icon name="info" [size]="13" classNames="shrink-0"></app-icon>
          <span>Demonstration data: SHA-512 hashes and artifacts are simulated values</span>
        </div>
      </div>

      <!-- Compact Summary Strip -->
      <div class="argus-panel grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-line">
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Total Artifacts</span>
          <span class="text-sm font-semibold font-mono text-ink-primary tabular-nums">{{ totalEvidence() }}</span>
        </div>
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Verified (Demo)</span>
          <span class="text-sm font-semibold font-mono tabular-nums" style="color: var(--sev-healthy-text);">{{ verifiedCount() }}</span>
        </div>
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Executables</span>
          <span class="text-sm font-semibold font-mono tabular-nums" style="color: var(--sev-critical-text);">{{ binaryCount() }}</span>
        </div>
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Event Log Archives</span>
          <span class="text-sm font-semibold font-mono text-accent-text tabular-nums">{{ logCount() }}</span>
        </div>
      </div>

      <!-- Filter Toolbar -->
      <div class="argus-panel p-2.5 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-2.5">
        <div class="flex-1 max-w-sm">
          <app-search-field
            [value]="searchQuery()"
            (valueChange)="searchQuery.set($event)"
            placeholder="Search evidence ID, file, or hash...">
          </app-search-field>
        </div>

        <div class="flex flex-wrap items-center gap-2 text-xs">
          <select
            [ngModel]="typeFilter()"
            (ngModelChange)="typeFilter.set($event)"
            aria-label="Filter by artifact type"
            class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
            <option value="ALL">Category: All Artifact Types</option>
            <option value="Windows Event Logs">Windows Event Logs (.evtx)</option>
            <option value="Process Information">Process Information (.dmp)</option>
            <option value="Registry Information">Registry Information (.reg)</option>
            <option value="Suspicious Executables">Suspicious Executables (.exe)</option>
            <option value="File Metadata">File Metadata</option>
            <option value="Network Records">Network Records (.pcap)</option>
          </select>

          <button
            *ngIf="searchQuery() || typeFilter() !== 'ALL'"
            type="button"
            (click)="resetFilters()"
            class="px-2.5 py-1.5 rounded border border-line bg-surface-secondary hover:bg-surface-hover text-xs text-ink-secondary hover:text-ink-primary transition-colors">
            Reset
          </button>
        </div>
      </div>

      <!-- Evidence Inventory Grid -->
      <div class="argus-table-wrap">
        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr>
                <th class="argus-th">Evidence ID</th>
                <th class="argus-th">Filename</th>
                <th class="argus-th">Artifact Type</th>
                <th class="argus-th">Endpoint</th>
                <th class="argus-th">Incident</th>
                <th class="argus-th">Collected</th>
                <th class="argus-th text-right">Size</th>
                <th class="argus-th">Integrity</th>
                <th class="argus-th text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              <tr
                *ngFor="let ev of filteredEvidence()"
                [attr.data-selected]="selectedEvidence?.id === ev.id"
                (click)="selectedEvidence = ev"
                class="argus-tr cursor-pointer">
                <td class="argus-td font-mono text-xs font-semibold text-accent-text whitespace-nowrap">{{ ev.evidenceId }}</td>
                <td class="argus-td min-w-[165px] max-w-[240px]">
                  <div class="text-xs font-medium text-ink-primary truncate">{{ ev.fileName }}</div>
                  <div class="font-mono text-[10.5px] text-ink-secondary truncate" [title]="ev.filePath">{{ ev.filePath }}</div>
                </td>
                <td class="argus-td whitespace-nowrap">
                  <span class="px-1.5 py-0.5 rounded text-[11px] bg-surface-secondary border border-line text-ink-secondary whitespace-nowrap">
                    {{ ev.evidenceType }}
                  </span>
                </td>
                <td class="argus-td font-mono text-xs text-ink-primary whitespace-nowrap">{{ ev.hostname }}</td>
                <td class="argus-td font-mono text-xs text-accent-text whitespace-nowrap">
                  <a
                    [routerLink]="['/investigations', ev.incidentId]"
                    (click)="$event.stopPropagation()"
                    class="hover:underline">
                    {{ getIncidentNumber(ev.incidentId) }}
                  </a>
                </td>
                <td class="argus-td font-mono text-[11px] text-ink-secondary whitespace-nowrap" [title]="ev.collectionTimestamp">{{ formatTimestamp(ev.collectionTimestamp) }}</td>
                <td class="argus-td font-mono text-xs text-right text-ink-secondary tabular-nums whitespace-nowrap">{{ ev.fileSize }}</td>
                <td class="argus-td">
                  <app-status-badge [status]="ev.integrityStatus"></app-status-badge>
                </td>
                <td class="argus-td text-right">
                  <button
                    type="button"
                    (click)="$event.stopPropagation(); verifyEvidence(ev.id)"
                    class="px-2 py-1 rounded border border-line bg-surface hover:bg-surface-hover text-[11px] font-medium text-ink-primary transition-colors whitespace-nowrap">
                    Verify
                  </button>
                </td>
              </tr>

              <tr *ngIf="filteredEvidence().length === 0">
                <td colspan="9">
                  <app-empty-state
                    icon="database"
                    title="No evidence artifacts match your filters"
                    description="Adjust your search query or artifact category filter."
                    actionLabel="Clear filters"
                    (action)="resetFilters()">
                  </app-empty-state>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Evidence Detail Side Panel -->
      <app-side-panel
        [open]="!!selectedEvidence"
        [title]="selectedEvidence ? selectedEvidence.fileName : ''"
        [subtitle]="selectedEvidence ? selectedEvidence.evidenceId + ' · ' + selectedEvidence.evidenceType : ''"
        size="lg"
        (close)="selectedEvidence = null">
        <ng-container *ngIf="selectedEvidence as ev">
          <div class="flex flex-wrap items-center justify-between gap-2 pb-4 border-b border-line-subtle">
            <app-status-badge [status]="ev.integrityStatus"></app-status-badge>
            <a
              [routerLink]="['/investigations', ev.incidentId]"
              (click)="selectedEvidence = null"
              class="text-xs font-medium text-accent-text hover:underline inline-flex items-center gap-1">
              <span>Inspect incident {{ getIncidentNumber(ev.incidentId) }}</span>
              <app-icon name="external-link" [size]="12"></app-icon>
            </a>
          </div>

          <div class="argus-panel-secondary p-3.5">
            <dl class="grid grid-cols-2 gap-x-4 gap-y-2.5 text-xs">
              <div>
                <dt class="text-[11px] text-ink-secondary">Evidence ID</dt>
                <dd class="font-mono font-semibold text-accent-text mt-0.5">{{ ev.evidenceId }}</dd>
              </div>
              <div>
                <dt class="text-[11px] text-ink-secondary">Source Endpoint</dt>
                <dd class="font-mono font-semibold text-ink-primary mt-0.5">{{ ev.hostname }}</dd>
              </div>
              <div>
                <dt class="text-[11px] text-ink-secondary">Collection Timestamp</dt>
                <dd class="font-mono text-ink-primary mt-0.5">{{ ev.collectionTimestamp }}</dd>
              </div>
              <div>
                <dt class="text-[11px] text-ink-secondary">File Size</dt>
                <dd class="font-mono text-ink-primary mt-0.5">{{ ev.fileSize }}</dd>
              </div>
              <div class="col-span-2">
                <dt class="text-[11px] text-ink-secondary">Collection Tool</dt>
                <dd class="text-ink-primary mt-0.5">{{ ev.collectionSource }}</dd>
              </div>
            </dl>
          </div>

          <div class="space-y-1.5">
            <h4 class="text-xs font-semibold text-ink-primary">Original Endpoint Path</h4>
            <app-code-viewer [code]="ev.filePath" language="text" title="File Path"></app-code-viewer>
          </div>

          <div class="space-y-1.5">
            <h4 class="text-xs font-semibold text-ink-primary">SHA-512 Digest</h4>
            <app-code-viewer [code]="ev.sha512Hash" language="hash" title="SHA-512 Checksum"></app-code-viewer>
          </div>

          <div class="space-y-1">
            <h4 class="text-xs font-semibold text-ink-primary">Artifact Notes</h4>
            <p class="text-xs text-ink-secondary leading-relaxed">{{ ev.artifactNotes }}</p>
          </div>

          <div
            class="p-3 rounded-md border text-[11px] leading-relaxed"
            style="color: var(--sev-medium-text); background-color: var(--sev-medium-bg); border-color: var(--sev-medium-border);">
            <strong>Simulation Notice:</strong> Cryptographic hashes and artifacts shown here are simulated demonstration records and do not represent live disk seizures.
          </div>
        </ng-container>

        <div panel-footer class="flex items-center justify-between gap-2">
          <button
            *ngIf="selectedEvidence"
            type="button"
            (click)="verifyEvidence(selectedEvidence.id)"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors">
            <app-icon name="shield-check" [size]="13"></app-icon>
            <span>Recalculate Integrity (Demo)</span>
          </button>
          <button
            type="button"
            (click)="selectedEvidence = null"
            class="px-3 py-1.5 rounded border border-line bg-surface hover:bg-surface-hover text-xs font-medium text-ink-primary transition-colors">
            Close
          </button>
        </div>
      </app-side-panel>
    </div>
  `
})
export class EvidenceComponent {
  state = inject(SecurityStateService);

  searchQuery = signal<string>('');
  typeFilter = signal<string>('ALL');
  selectedEvidence: ForensicEvidence | null = null;

  totalEvidence = computed(() => this.state.evidence().length);
  verifiedCount = computed(() => this.state.evidence().filter(e => e.integrityStatus.includes('Verified')).length);
  binaryCount = computed(() => this.state.evidence().filter(e => e.evidenceType === 'Suspicious Executables').length);
  logCount = computed(() => this.state.evidence().filter(e => e.evidenceType === 'Windows Event Logs').length);

  filteredEvidence = computed(() => {
    let list = this.state.evidence();
    const q = this.searchQuery().toLowerCase().trim();

    if (q) {
      list = list.filter(
        e =>
          e.fileName.toLowerCase().includes(q) ||
          e.evidenceId.toLowerCase().includes(q) ||
          e.sha512Hash.toLowerCase().includes(q) ||
          e.hostname.toLowerCase().includes(q) ||
          e.filePath.toLowerCase().includes(q)
      );
    }

    if (this.typeFilter() !== 'ALL') {
      list = list.filter(e => e.evidenceType === this.typeFilter());
    }

    return list;
  });

  verifyEvidence(id: string): void {
    this.state.verifyEvidenceIntegrity(id);
    if (this.selectedEvidence?.id === id) {
      this.selectedEvidence = this.state.getEvidenceById(id) || this.selectedEvidence;
    }
  }

  resetFilters(): void {
    this.searchQuery.set('');
    this.typeFilter.set('ALL');
  }

  getIncidentNumber(id: string): string {
    return this.state.getIncidentById(id)?.incidentNumber || id;
  }

  formatTimestamp = formatCompactTimestamp;
}
