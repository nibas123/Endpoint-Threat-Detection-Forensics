import { Component, inject, computed, signal, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, RouterModule } from '@angular/router';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { SeverityBadgeComponent } from '../../shared/components/ui/severity-badge.component';
import { StatusBadgeComponent } from '../../shared/components/ui/status-badge.component';
import { EmptyStateComponent } from '../../shared/components/ui/empty-state.component';
import { SidePanelComponent } from '../../shared/components/ui/side-panel.component';
import { CodeViewerComponent } from '../../shared/components/ui/code-viewer.component';
import { SearchFieldComponent } from '../../shared/components/ui/search-field.component';
import { SigmaRule } from '../../core/models/security.models';
import { formatLogSourceShort } from '../../shared/utils/formatters';

@Component({
  selector: 'app-rules',
  standalone: true,
  imports: [
    CommonModule,
    FormsModule,
    RouterModule,
    IconComponent,
    SeverityBadgeComponent,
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
          <div class="flex items-center gap-2.5">
            <h1 class="text-[22px] font-semibold text-ink-primary tracking-tight leading-tight">
              Detection Rules
            </h1>
            <span class="px-2 py-0.5 rounded text-[10.5px] font-mono font-medium bg-surface-secondary border border-line text-ink-secondary">
              Sigma v2.0
            </span>
          </div>
          <p class="text-[13px] text-ink-secondary mt-1">
            Detection engineering library mapped to MITRE ATT&amp;CK tactics and Windows telemetry sources.
          </p>
        </div>

        <div
          class="inline-flex items-center gap-2 px-2.5 py-1.5 rounded-md border text-[11px] self-start sm:self-auto"
          style="color: var(--sev-medium-text); background-color: var(--sev-medium-bg); border-color: var(--sev-medium-border);">
          <app-icon name="info" [size]="13" classNames="shrink-0"></app-icon>
          <span>Simulated rule evaluations against mock telemetry</span>
        </div>
      </div>

      <!-- Compact Summary Strip -->
      <div class="argus-panel grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-line">
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Total Rules</span>
          <span class="text-sm font-semibold font-mono text-ink-primary tabular-nums">{{ totalRules() }}</span>
        </div>
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Active Rules</span>
          <span class="text-sm font-semibold font-mono tabular-nums" style="color: var(--sev-healthy-text);">{{ activeRules() }}</span>
        </div>
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Disabled</span>
          <span class="text-sm font-semibold font-mono text-ink-secondary tabular-nums">{{ disabledRules() }}</span>
        </div>
        <div class="px-4 py-2.5 flex items-center justify-between">
          <span class="text-xs text-ink-secondary">Simulated Triggers</span>
          <span class="text-sm font-semibold font-mono text-accent-text tabular-nums">{{ totalTriggers() }}</span>
        </div>
      </div>

      <!-- Filter Toolbar -->
      <div class="argus-panel p-2.5 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-2.5">
        <div class="flex-1 max-w-sm">
          <app-search-field
            [value]="searchQuery()"
            (valueChange)="searchQuery.set($event)"
            placeholder="Search rules, ID, or MITRE...">
          </app-search-field>
        </div>

        <div class="flex flex-wrap items-center gap-2 text-xs">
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
            [ngModel]="statusFilter()"
            (ngModelChange)="statusFilter.set($event)"
            aria-label="Filter by rule status"
            class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
            <option value="ALL">Status: All</option>
            <option value="Active">Active</option>
            <option value="Disabled">Disabled</option>
          </select>

          <button
            *ngIf="searchQuery() || severityFilter() !== 'ALL' || statusFilter() !== 'ALL'"
            type="button"
            (click)="resetFilters()"
            class="px-2.5 py-1.5 rounded border border-line bg-surface-secondary hover:bg-surface-hover text-xs text-ink-secondary hover:text-ink-primary transition-colors">
            Reset
          </button>
        </div>
      </div>

      <!-- Rule Library Table -->
      <div class="argus-table-wrap">
        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr>
                <th class="argus-th">Rule Name</th>
                <th class="argus-th">Rule ID</th>
                <th class="argus-th">MITRE ATT&amp;CK</th>
                <th class="argus-th">Severity</th>
                <th class="argus-th">Log Source</th>
                <th class="argus-th">Status</th>
                <th class="argus-th text-center">Triggers</th>
                <th class="argus-th text-right">Configuration</th>
              </tr>
            </thead>
            <tbody>
              <tr
                *ngFor="let rule of filteredRules()"
                [attr.data-selected]="selectedRule?.id === rule.id"
                (click)="selectRule(rule)"
                class="argus-tr cursor-pointer">
                <td class="argus-td font-medium text-ink-primary max-w-[210px] truncate">
                  {{ rule.title }}
                </td>
                <td class="argus-td font-mono text-xs font-semibold text-accent-text whitespace-nowrap">{{ rule.ruleId }}</td>
                <td class="argus-td whitespace-nowrap max-w-[145px] truncate">
                  <span class="font-mono text-xs text-ink-primary">{{ rule.mitreTechniqueId }}</span>
                  <span class="text-[11px] text-ink-secondary ml-1">{{ rule.mitreTactic }}</span>
                </td>
                <td class="argus-td">
                  <app-severity-badge [severity]="rule.severity"></app-severity-badge>
                </td>
                <td class="argus-td font-mono text-[11px] text-ink-secondary whitespace-nowrap" [title]="rule.logSource">
                  {{ formatLogSource(rule.logSource) }}
                </td>
                <td class="argus-td">
                  <app-status-badge [status]="rule.status"></app-status-badge>
                </td>
                <td class="argus-td text-center font-mono text-xs font-semibold tabular-nums">{{ rule.triggerCount }}</td>
                <td class="argus-td text-right">
                  <button
                    type="button"
                    (click)="$event.stopPropagation(); state.toggleRuleStatus(rule.id)"
                    class="px-2 py-1 rounded border border-line bg-surface hover:bg-surface-hover text-[11px] font-medium text-ink-primary transition-colors">
                    {{ rule.status === 'Active' ? 'Disable' : 'Enable' }}
                  </button>
                </td>
              </tr>

              <tr *ngIf="filteredRules().length === 0">
                <td colspan="8">
                  <app-empty-state
                    icon="file-code"
                    title="No Sigma rules match your filters"
                    description="Clear search terms or reset severity/status filters to view the full rule catalog."
                    actionLabel="Clear filters"
                    (action)="resetFilters()">
                  </app-empty-state>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Rule Inspector Side Panel -->
      <app-side-panel
        [open]="!!selectedRule"
        [title]="selectedRule ? selectedRule.title : ''"
        [subtitle]="selectedRule ? selectedRule.ruleId + ' · Author: ' + getRuleAuthor(selectedRule) : ''"
        size="xl"
        (close)="selectedRule = null">
        <ng-container *ngIf="selectedRule as rule">
          <!-- Status & Trigger Metadata -->
          <div class="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-line-subtle">
            <div class="flex items-center gap-2">
              <app-severity-badge [severity]="rule.severity"></app-severity-badge>
              <app-status-badge [status]="rule.status"></app-status-badge>
            </div>
            <button
              type="button"
              (click)="toggleSelectedRule(rule)"
              class="px-3 py-1 rounded border border-line bg-surface hover:bg-surface-hover text-xs font-medium text-ink-primary transition-colors">
              {{ rule.status === 'Active' ? 'Disable Rule' : 'Enable Rule' }}
            </button>
          </div>

          <!-- Technical Mapping Grid -->
          <div class="argus-panel-secondary p-3.5">
            <dl class="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <div>
                <dt class="text-[11px] text-ink-secondary">MITRE ATT&amp;CK Technique</dt>
                <dd class="font-mono font-semibold text-accent-text mt-0.5">{{ rule.mitreTechniqueId }} ({{ rule.mitreTactic }})</dd>
              </div>
              <div>
                <dt class="text-[11px] text-ink-secondary">Event Log Source</dt>
                <dd class="font-mono text-ink-primary mt-0.5">{{ rule.logSource }}</dd>
              </div>
              <div>
                <dt class="text-[11px] text-ink-secondary">Simulated Matches</dt>
                <dd class="font-mono font-semibold text-ink-primary mt-0.5 tabular-nums">{{ rule.triggerCount }} triggers</dd>
              </div>
            </dl>
          </div>

          <!-- Description -->
          <div class="space-y-1">
            <h4 class="text-xs font-semibold text-ink-primary">Rule Description</h4>
            <p class="text-xs text-ink-secondary leading-relaxed">{{ rule.description }}</p>
          </div>

          <!-- Detection Logic -->
          <div class="space-y-1.5">
            <h4 class="text-xs font-semibold text-ink-primary">Detection Logic Condition</h4>
            <app-code-viewer [code]="rule.detectionLogic" language="text" title="Condition Summary"></app-code-viewer>
          </div>

          <!-- Syntax-Highlighted Sigma YAML -->
          <div class="space-y-1.5">
            <h4 class="text-xs font-semibold text-ink-primary">Sigma YAML Definition</h4>
            <app-code-viewer
              [code]="rule.sigmaYaml"
              language="yaml"
              [title]="rule.ruleId + '.yml'">
            </app-code-viewer>
          </div>
        </ng-container>

        <div panel-footer class="flex items-center justify-between text-xs">
          <span class="text-ink-muted">Simulated detection rule evaluation</span>
          <button
            type="button"
            (click)="selectedRule = null"
            class="px-3 py-1.5 rounded border border-line bg-surface hover:bg-surface-hover text-xs font-medium text-ink-primary transition-colors">
            Close
          </button>
        </div>
      </app-side-panel>
    </div>
  `
})
export class RulesComponent implements OnInit {
  state = inject(SecurityStateService);
  route = inject(ActivatedRoute);

  searchQuery = signal<string>('');
  severityFilter = signal<string>('ALL');
  statusFilter = signal<string>('ALL');
  selectedRule: SigmaRule | null = null;

  totalRules = computed(() => this.state.rules().length);
  activeRules = computed(() => this.state.rules().filter(r => r.status === 'Active').length);
  disabledRules = computed(() => this.state.rules().filter(r => r.status !== 'Active').length);
  totalTriggers = computed(() => this.state.rules().reduce((acc, r) => acc + r.triggerCount, 0));

  filteredRules = computed(() => {
    let list = this.state.rules();
    const q = this.searchQuery().toLowerCase().trim();

    if (q) {
      list = list.filter(
        r =>
          r.title.toLowerCase().includes(q) ||
          r.ruleId.toLowerCase().includes(q) ||
          r.mitreTechniqueId.toLowerCase().includes(q) ||
          r.mitreTactic.toLowerCase().includes(q) ||
          r.description.toLowerCase().includes(q)
      );
    }

    if (this.severityFilter() !== 'ALL') {
      list = list.filter(r => r.severity === this.severityFilter());
    }

    if (this.statusFilter() !== 'ALL') {
      list = list.filter(r => r.status === this.statusFilter());
    }

    return list;
  });

  ngOnInit(): void {
    this.route.queryParams.subscribe(params => {
      if (params['tech']) {
        this.searchQuery.set(params['tech']);
      }
    });
  }

  selectRule(rule: SigmaRule): void {
    this.selectedRule = rule;
  }

  toggleSelectedRule(rule: SigmaRule): void {
    this.state.toggleRuleStatus(rule.id);
    this.selectedRule = this.state.getRuleById(rule.id) || null;
  }

  resetFilters(): void {
    this.searchQuery.set('');
    this.severityFilter.set('ALL');
    this.statusFilter.set('ALL');
  }

  getRuleAuthor(rule: SigmaRule): string {
    if (rule.author && rule.author.trim()) {
      return rule.author;
    }
    const match = rule.sigmaYaml?.match(/^author:\s*(.+)$/m);
    return match ? match[1].trim() : 'ARGUS Detection Team';
  }

  formatLogSource = formatLogSourceShort;
}
