import { Component, inject, OnInit, AfterViewInit, OnDestroy, ElementRef, ViewChild, effect, computed, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule, Router } from '@angular/router';
import * as echarts from 'echarts';
import { SecurityStateService } from '../../core/services/security-state.service';
import { ThemeService } from '../../core/services/theme.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { SeverityBadgeComponent } from '../../shared/components/ui/severity-badge.component';
import { StatusBadgeComponent } from '../../shared/components/ui/status-badge.component';
import { LoadingSkeletonComponent } from '../../shared/components/ui/loading-skeleton.component';
import { formatCompactTimestamp, formatLocalTimeOnly, formatLocalTimePart, formatOsShort } from '../../shared/utils/formatters';

@Component({
  selector: 'app-overview',
  standalone: true,
  imports: [CommonModule, RouterModule, IconComponent, SeverityBadgeComponent, StatusBadgeComponent, LoadingSkeletonComponent],
  template: `
    <div class="space-y-6">
      <!-- A. Compact Header Section -->
      <div class="flex flex-col md:flex-row md:items-end justify-between gap-4 pb-4 border-b border-line">
        <div>
          <h1 class="text-[22px] font-semibold text-ink-primary tracking-tight leading-tight">
            Overview
          </h1>
          <p class="text-[13px] text-ink-secondary mt-1">
            Windows endpoint monitoring, Sigma detection activity, and correlated forensic telemetry.
          </p>
        </div>

        <div class="flex flex-wrap items-center gap-2.5 text-xs">
          <div class="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-surface border border-line text-[11px] text-ink-secondary">
            <span class="w-1.5 h-1.5 rounded-full" style="background-color: var(--sev-healthy-dot);"></span>
            <span class="text-ink-primary font-medium">Monitoring active</span>
            <span class="text-ink-muted">&middot;</span>
            <span class="font-mono text-ink-secondary tabular-nums">Updated {{ lastUpdated() }}</span>
          </div>

          <!-- Global Timeframe Selector -->
          <div class="inline-flex flex-wrap items-center p-0.5 rounded-md bg-surface-secondary border border-line" role="group" aria-label="Telemetry timeframe">
            <button
              *ngFor="let tf of timeframes"
              type="button"
              (click)="setTimeframe(tf)"
              [attr.aria-pressed]="selectedTimeframe() === tf"
              class="px-2.5 py-1.5 sm:py-1 rounded text-[11px] font-medium transition-colors duration-150"
              [ngClass]="
                selectedTimeframe() === tf
                  ? 'bg-surface text-ink-primary border border-line shadow-sm'
                  : 'text-ink-secondary hover:text-ink-primary border border-transparent'
              ">
              {{ tf }}
            </button>
          </div>

          <button
            type="button"
            (click)="refreshTelemetry()"
            class="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-surface hover:bg-surface-hover border border-line text-ink-primary text-xs font-medium transition-colors min-h-[34px] sm:min-h-0">
            <app-icon name="refresh-cw" [size]="13" [classNames]="isRefreshing() ? 'animate-spin text-accent' : 'text-ink-secondary'"></app-icon>
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <!-- B. Compact Security Posture Strip -->
      <section aria-label="Security posture summary" class="argus-panel">
        <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x divide-line">
          <a routerLink="/endpoints" class="px-4 py-3 hover:bg-surface-hover transition-colors block">
            <div class="text-[11px] font-medium text-ink-secondary">Total Endpoints</div>
            <div class="mt-1 flex items-baseline justify-between gap-2">
              <span class="text-lg font-semibold font-mono text-ink-primary tabular-nums">{{ state.totalEndpoints() }}</span>
              <span class="text-[11px] font-mono text-ink-secondary">100% agent</span>
            </div>
          </a>

          <a routerLink="/endpoints" class="px-4 py-3 hover:bg-surface-hover transition-colors block">
            <div class="text-[11px] font-medium text-ink-secondary">Online Endpoints</div>
            <div class="mt-1 flex items-baseline justify-between gap-2">
              <span class="text-lg font-semibold font-mono tabular-nums" style="color: var(--sev-healthy-text);">{{ state.onlineEndpoints() }}</span>
              <span class="text-[11px] font-mono text-ink-secondary tabular-nums">{{ onlinePercent() }}%</span>
            </div>
          </a>

          <a routerLink="/incidents" class="px-4 py-3 hover:bg-surface-hover transition-colors block">
            <div class="text-[11px] font-medium text-ink-secondary">Active Threats</div>
            <div class="mt-1 flex items-baseline justify-between gap-2">
              <span class="text-lg font-semibold font-mono tabular-nums" style="color: var(--sev-high-text);">{{ formatCount(state.activeThreatsCount()) }}</span>
              <span class="text-[11px] text-ink-secondary">{{ state.incidents().length }} cases</span>
            </div>
          </a>

          <a routerLink="/incidents" class="px-4 py-3 hover:bg-surface-hover transition-colors block">
            <div class="text-[11px] font-medium text-ink-secondary">Critical Incidents</div>
            <div class="mt-1 flex items-baseline justify-between gap-2">
              <span class="text-lg font-semibold font-mono tabular-nums" style="color: var(--sev-critical-text);">{{ formatCount(state.criticalIncidentsCount()) }}</span>
              <span class="text-[11px] text-ink-secondary">Immediate</span>
            </div>
          </a>

          <a routerLink="/events" class="px-4 py-3 hover:bg-surface-hover transition-colors block">
            <div class="text-[11px] font-medium text-ink-secondary">Events Collected</div>
            <div class="mt-1 flex items-baseline justify-between gap-2">
              <span class="text-lg font-semibold font-mono text-ink-primary tabular-nums">{{ state.eventsCollectedToday() | number }}</span>
              <span class="text-[11px] font-mono text-ink-secondary">{{ state.events().length }} indexed</span>
            </div>
          </a>

          <a routerLink="/rules" class="px-4 py-3 hover:bg-surface-hover transition-colors block">
            <div class="text-[11px] font-medium text-ink-secondary">Active Sigma Rules</div>
            <div class="mt-1 flex items-baseline justify-between gap-2">
              <span class="text-lg font-semibold font-mono text-accent-text tabular-nums">{{ formatCount(state.activeRulesCount()) }}</span>
              <span class="text-[11px] text-ink-secondary">of {{ state.rules().length }}</span>
            </div>
          </a>
        </div>
      </section>

      <!-- C. Threat Activity Visualization -->
      <section class="argus-panel p-4 sm:p-5">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
          <div>
            <h2 class="text-sm font-semibold text-ink-primary">Threat Activity</h2>
            <p class="text-xs text-ink-secondary mt-0.5">
              Sigma-evaluated alert distribution across severity levels ({{ selectedTimeframe() }}).
            </p>
          </div>
          <div class="flex items-center gap-3 text-[11px] text-ink-secondary font-mono">
            <span class="inline-flex items-center gap-1.5">
              <span class="w-2 h-2 rounded-full" style="background-color: var(--sev-critical-dot);"></span>Critical
            </span>
            <span class="inline-flex items-center gap-1.5">
              <span class="w-2 h-2 rounded-full" style="background-color: var(--sev-high-dot);"></span>High
            </span>
            <span class="inline-flex items-center gap-1.5">
              <span class="w-2 h-2 rounded-full" style="background-color: var(--sev-medium-dot);"></span>Medium
            </span>
            <span class="inline-flex items-center gap-1.5">
              <span class="w-2 h-2 rounded-full" style="background-color: var(--sev-low-dot);"></span>Low
            </span>
          </div>
        </div>

        <div #threatChartContainer class="w-full h-64"></div>
      </section>

      <!-- D & F. Endpoint Health + MITRE ATT&CK Activity -->
      <div class="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <!-- D. Endpoint Health (7 cols) -->
        <section class="lg:col-span-7 argus-panel overflow-hidden flex flex-col">
          <div class="px-4 py-3 border-b border-line flex items-center justify-between gap-3">
            <div>
              <h2 class="text-sm font-semibold text-ink-primary">Endpoint Health</h2>
              <p class="text-xs text-ink-secondary mt-0.5">Windows hosts prioritized by risk score</p>
            </div>
            <div class="flex items-center gap-3">
              <div class="hidden sm:flex items-center gap-2 text-[11px] font-mono text-ink-secondary">
                <span>Online <strong class="text-ink-primary">{{ state.onlineEndpoints() }}</strong></span>
                <span>&middot;</span>
                <span>At Risk <strong style="color: var(--sev-critical-text);">{{ atRiskCount() }}</strong></span>
                <span>&middot;</span>
                <span>Investigating <strong style="color: var(--sev-medium-text);">{{ investigatingHostsCount() }}</strong></span>
                <span>&middot;</span>
                <span>Offline <strong class="text-ink-primary">{{ offlineHostsCount() }}</strong></span>
              </div>
              <a routerLink="/endpoints" class="text-xs font-medium text-accent-text hover:underline inline-flex items-center gap-1 whitespace-nowrap shrink-0">
                <span>All {{ state.totalEndpoints() }}</span>
                <app-icon name="chevron-right" [size]="13"></app-icon>
              </a>
            </div>
          </div>

          <div class="overflow-x-auto flex-1">
            <app-loading-skeleton *ngIf="isRefreshing(); else endpointHealthTable" variant="table" [rows]="5"></app-loading-skeleton>
            <ng-template #endpointHealthTable>
              <table class="w-full text-left border-collapse">
                <thead>
                  <tr>
                    <th class="argus-th">Hostname</th>
                    <th class="argus-th">OS</th>
                    <th class="argus-th">IP</th>
                    <th class="argus-th text-center">Risk</th>
                    <th class="argus-th hidden xl:table-cell">Heartbeat</th>
                    <th class="argus-th text-right">Status</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    *ngFor="let ep of topEndpoints()"
                    (click)="navigateToEndpoint(ep.id)"
                    class="argus-tr cursor-pointer">
                    <td class="argus-td font-mono text-xs font-semibold text-ink-primary whitespace-nowrap">
                      {{ ep.hostname }}
                    </td>
                    <td class="argus-td text-xs text-ink-secondary whitespace-nowrap" [title]="ep.os">{{ formatOsShort(ep.os) }}</td>
                    <td class="argus-td font-mono text-xs text-ink-secondary whitespace-nowrap">{{ ep.ipAddress }}</td>
                    <td class="argus-td text-center font-mono text-xs font-semibold tabular-nums" [style.color]="riskColor(ep.riskScore)">
                      {{ ep.riskScore }}
                    </td>
                    <td class="argus-td hidden xl:table-cell font-mono text-[11px] text-ink-secondary whitespace-nowrap">{{ ep.lastHeartbeat }}</td>
                    <td class="argus-td text-right">
                      <app-status-badge [status]="ep.agentStatus"></app-status-badge>
                    </td>
                  </tr>
                </tbody>
              </table>
            </ng-template>
          </div>
        </section>

        <!-- F. MITRE ATT&CK Activity (5 cols) -->
        <section class="lg:col-span-5 argus-panel overflow-hidden flex flex-col">
          <div class="px-4 py-3 border-b border-line flex items-center justify-between">
            <div>
              <h2 class="text-sm font-semibold text-ink-primary">MITRE ATT&amp;CK Activity</h2>
              <p class="text-xs text-ink-secondary mt-0.5">Frequently matched adversary techniques</p>
            </div>
            <span class="text-[11px] font-mono text-ink-muted">v14.1</span>
          </div>

          <div class="divide-y divide-line-subtle flex-1">
            <button
              *ngFor="let tech of mitreTechniques()"
              type="button"
              (click)="filterByTechnique(tech.id)"
              class="w-full px-4 py-3 text-left hover:bg-surface-hover transition-colors flex flex-col gap-2">
              <div class="flex items-center justify-between gap-2 w-full">
                <div class="flex items-center gap-2 min-w-0">
                  <span class="font-mono text-[11px] font-semibold px-1.5 py-0.5 rounded bg-surface-secondary border border-line text-accent-text shrink-0">
                    {{ tech.id }}
                  </span>
                  <span class="text-xs font-medium text-ink-primary truncate">{{ tech.name }}</span>
                </div>
                <div class="flex items-center gap-2 shrink-0">
                  <span class="font-mono text-xs font-semibold text-ink-primary tabular-nums">{{ tech.hits }}</span>
                  <app-severity-badge [severity]="tech.severity" [showDot]="false"></app-severity-badge>
                </div>
              </div>

              <div class="flex items-center justify-between gap-3 w-full">
                <div class="flex-1 h-1 rounded-full bg-surface-secondary overflow-hidden">
                  <div
                    class="h-full rounded-full transition-all duration-300"
                    [style.width.%]="tech.percentage"
                    [style.backgroundColor]="techBarColor(tech.severity)">
                  </div>
                </div>
                <span class="text-[10.5px] text-ink-secondary shrink-0">{{ tech.tactic }}</span>
              </div>
            </button>
          </div>
        </section>
      </div>

      <!-- E. Recent Correlated Incidents -->
      <section class="argus-panel overflow-hidden">
        <div class="px-4 py-3 border-b border-line flex items-center justify-between">
          <div>
            <h2 class="text-sm font-semibold text-ink-primary">Recent Incidents</h2>
            <p class="text-xs text-ink-secondary mt-0.5">Multi-stage threat chains reconstructed from correlated Windows events</p>
          </div>
          <a routerLink="/incidents" class="text-xs font-medium text-accent-text hover:underline inline-flex items-center gap-1">
            <span>All incidents</span>
            <app-icon name="chevron-right" [size]="13"></app-icon>
          </a>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr>
                <th class="argus-th">Incident ID</th>
                <th class="argus-th">Title</th>
                <th class="argus-th">Endpoint</th>
                <th class="argus-th">Severity</th>
                <th class="argus-th text-center">Correlated Events</th>
                <th class="argus-th">Detection Time</th>
                <th class="argus-th text-right">Status</th>
              </tr>
            </thead>
            <tbody>
              <tr
                *ngFor="let inc of state.incidents().slice(0, 5)"
                [routerLink]="['/investigations', inc.id]"
                class="argus-tr cursor-pointer">
                <td class="argus-td font-mono text-xs font-semibold text-accent-text whitespace-nowrap">
                  {{ inc.incidentNumber }}
                </td>
                <td class="argus-td max-w-[260px]">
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
                <td class="argus-td font-mono text-[11px] text-ink-secondary max-w-[140px] truncate" [title]="inc.firstObserved">{{ formatCompact(inc.firstObserved) }}</td>
                <td class="argus-td text-right">
                  <app-status-badge [status]="inc.status"></app-status-badge>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- G. Recent Security Events & Frequently Triggered Rules -->
      <div class="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <!-- Recent Security Events (7 cols) -->
        <section class="lg:col-span-7 argus-panel overflow-hidden">
          <div class="px-4 py-3 border-b border-line flex items-center justify-between">
            <div>
              <h2 class="text-sm font-semibold text-ink-primary">Recent Security Events</h2>
              <p class="text-xs text-ink-secondary mt-0.5">Live Windows Sysmon telemetry feed</p>
            </div>
            <a routerLink="/events" class="text-xs font-medium text-accent-text hover:underline inline-flex items-center gap-1">
              <span>Event explorer</span>
              <app-icon name="chevron-right" [size]="13"></app-icon>
            </a>
          </div>

          <div class="divide-y divide-line-subtle">
            <div
              *ngFor="let evt of state.events().slice(0, 6)"
              routerLink="/events"
              class="px-4 py-2.5 hover:bg-surface-hover transition-colors cursor-pointer">
              <div class="flex flex-wrap items-center justify-between gap-2 mb-1">
                <div class="flex items-center gap-2 min-w-0">
                  <span class="font-mono text-[11px] text-ink-secondary tabular-nums">{{ formatTimeOnly(evt.timestamp) }}</span>
                  <span class="font-mono text-xs font-semibold text-ink-primary">{{ evt.hostname }}</span>
                  <span class="px-1.5 py-0.2 rounded text-[10.5px] bg-surface-secondary border border-line text-ink-secondary">
                    {{ evt.category }}
                  </span>
                </div>
                <app-severity-badge [severity]="evt.severity"></app-severity-badge>
              </div>
              <div class="flex items-center justify-between gap-3">
                <div class="font-mono text-[11px] text-ink-secondary truncate">
                  <span class="text-ink-primary font-medium">{{ evt.processName }}</span> &middot; {{ evt.commandLine }}
                </div>
                <span *ngIf="evt.associatedRuleId" class="font-mono text-[10.5px] text-accent-text shrink-0">
                  {{ evt.associatedRuleId }}
                </span>
              </div>
            </div>
          </div>
        </section>

        <!-- Most Frequently Triggered Sigma Rules (5 cols) -->
        <section class="lg:col-span-5 argus-panel overflow-hidden">
          <div class="px-4 py-3 border-b border-line flex items-center justify-between">
            <div>
              <h2 class="text-sm font-semibold text-ink-primary">Top Triggered Sigma Rules</h2>
              <p class="text-xs text-ink-secondary mt-0.5">Detection signature hit frequency</p>
            </div>
            <a routerLink="/rules" class="text-xs font-medium text-accent-text hover:underline inline-flex items-center gap-1">
              <span>Rule library</span>
              <app-icon name="chevron-right" [size]="13"></app-icon>
            </a>
          </div>

          <div class="divide-y divide-line-subtle">
            <a
              *ngFor="let rule of state.rules().slice(0, 6)"
              [routerLink]="['/rules']"
              [queryParams]="{ tech: rule.ruleId }"
              class="px-4 py-2.5 hover:bg-surface-hover transition-colors block">
              <div class="flex items-center justify-between gap-2">
                <span class="font-mono text-[11px] font-semibold text-accent-text">{{ rule.ruleId }}</span>
                <span class="font-mono text-xs font-semibold text-ink-primary tabular-nums">{{ rule.triggerCount }} hits</span>
              </div>
              <div class="text-xs font-medium text-ink-primary truncate mt-0.5">{{ rule.title }}</div>
              <div class="flex items-center justify-between text-[10.5px] text-ink-secondary mt-0.5">
                <span class="font-mono">{{ rule.mitreTechniqueId }} &middot; {{ rule.mitreTactic }}</span>
                <span class="font-mono">{{ rule.logSource.split('/')[0] }}</span>
              </div>
            </a>
          </div>
        </section>
      </div>
    </div>
  `
})
export class OverviewComponent implements OnInit, AfterViewInit, OnDestroy {
  state = inject(SecurityStateService);
  theme = inject(ThemeService);
  router = inject(Router);

  @ViewChild('threatChartContainer') chartElement!: ElementRef;
  private chartInstance: echarts.ECharts | null = null;

  isRefreshing = signal(false);
  timeframes = ['Last 24 Hours', 'Last 7 Days', 'Last 30 Days'];
  selectedTimeframe = signal('Last 24 Hours');
  lastUpdated = signal(this.formatNowUtc());

  mitreTechniques = computed(() => {
    const severityRank: Record<string, number> = { Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0 };
    const techniqueLabels: Record<string, string> = {
      'T1059.001': 'PowerShell Execution',
      'T1105': 'Ingress Tool Transfer',
      'T1547.001': 'Registry Run Keys',
      'T1055': 'Process Injection',
      'T1003.001': 'LSASS Memory',
      'T1204.002': 'Office Macro Execution',
      'T1071.001': 'Web C2 Protocol'
    };
    const grouped = new Map<string, { id: string; name: string; tactic: string; hits: number; severity: string }>();

    for (const rule of this.state.rules()) {
      const existing = grouped.get(rule.mitreTechniqueId);
      if (existing) {
        existing.hits += rule.triggerCount;
        if ((severityRank[rule.severity] ?? 0) > (severityRank[existing.severity] ?? 0)) {
          existing.severity = rule.severity;
        }
      } else {
        grouped.set(rule.mitreTechniqueId, {
          id: rule.mitreTechniqueId,
          name: techniqueLabels[rule.mitreTechniqueId] || rule.title,
          tactic: rule.mitreTactic,
          hits: rule.triggerCount,
          severity: rule.severity
        });
      }
    }

    const sorted = Array.from(grouped.values()).sort((a, b) => b.hits - a.hits).slice(0, 5);
    const maxHits = sorted[0]?.hits || 1;
    return sorted.map(t => ({
      ...t,
      percentage: Math.max(12, Math.round((t.hits / maxHits) * 100))
    }));
  });

  atRiskCount = computed(() => this.state.endpoints().filter(e => e.agentStatus === 'At Risk').length);
  investigatingHostsCount = computed(() => this.state.endpoints().filter(e => e.agentStatus === 'Under Investigation').length);
  offlineHostsCount = computed(() => this.state.endpoints().filter(e => e.agentStatus === 'Offline').length);
  onlinePercent = computed(() => {
    const total = this.state.totalEndpoints();
    return total ? Math.round((this.state.onlineEndpoints() / total) * 100) : 0;
  });

  topEndpoints = computed(() => {
    return [...this.state.endpoints()]
      .sort((a, b) => b.riskScore - a.riskScore)
      .slice(0, 5);
  });

  constructor() {
    effect(() => {
      // React instantaneously to Light / Dark / System theme switches
      this.theme.resolvedTheme();
      if (this.chartInstance) {
        setTimeout(() => this.renderChartOptions(), 0);
      }
    });
  }

  ngOnInit(): void {}

  ngAfterViewInit(): void {
    this.initChart();
    window.addEventListener('resize', this.onResize);
  }

  ngOnDestroy(): void {
    window.removeEventListener('resize', this.onResize);
    this.chartInstance?.dispose();
  }

  private onResize = () => {
    this.chartInstance?.resize();
  };

  initChart(): void {
    if (!this.chartElement) return;
    this.chartInstance = echarts.init(this.chartElement.nativeElement);
    this.renderChartOptions();
  }

  setTimeframe(tf: string): void {
    this.selectedTimeframe.set(tf);
    this.renderChartOptions();
  }

  renderChartOptions(): void {
    if (!this.chartInstance || typeof document === 'undefined') return;

    const styles = getComputedStyle(document.documentElement);
    const readVar = (name: string, fallback: string) => styles.getPropertyValue(name).trim() || fallback;

    const border = readVar('--border-default', '#272930');
    const borderSubtle = readVar('--border-subtle', '#1E2026');
    const surface = readVar('--bg-surface', '#17191F');
    const textPrimary = readVar('--text-primary', '#E8E9ED');
    const textSecondary = readVar('--text-secondary', '#92949E');

    const colCrit = readVar('--sev-critical-dot', '#EF4444');
    const colHigh = readVar('--sev-high-dot', '#F97316');
    const colMed = readVar('--sev-medium-dot', '#F59E0B');
    const colLow = readVar('--sev-low-dot', '#3B82F6');

    const datasets: Record<string, { labels: string[]; c: number[]; h: number[]; m: number[]; l: number[] }> = {
      'Last 24 Hours': {
        labels: ['00:00', '02:00', '04:00', '06:00', '08:00', '10:00', '12:00', '14:00', '16:00', '18:00', '20:00', '22:00'],
        c: [1, 0, 0, 2, 1, 6, 8, 4, 3, 2, 1, 2],
        h: [2, 1, 1, 3, 5, 12, 14, 9, 7, 5, 3, 4],
        m: [5, 4, 3, 6, 11, 24, 28, 19, 16, 12, 8, 9],
        l: [12, 9, 8, 14, 22, 45, 52, 38, 32, 28, 20, 22]
      },
      'Last 7 Days': {
        labels: ['Day 1', 'Day 2', 'Day 3', 'Day 4', 'Day 5', 'Day 6', 'Today'],
        c: [4, 2, 7, 3, 9, 5, 8],
        h: [11, 9, 16, 12, 21, 14, 18],
        m: [28, 22, 35, 29, 44, 31, 39],
        l: [64, 58, 72, 61, 88, 70, 82]
      },
      'Last 30 Days': {
        labels: ['Wk 1', 'Wk 2', 'Wk 3', 'Wk 4'],
        c: [14, 19, 11, 24],
        h: [42, 56, 38, 67],
        m: [110, 134, 98, 148],
        l: [280, 312, 265, 340]
      }
    };

    const active = datasets[this.selectedTimeframe()] || datasets['Last 24 Hours'];
    const isNarrowViewport = typeof window !== 'undefined' && window.innerWidth < 640;

    const option: echarts.EChartsOption = {
      backgroundColor: 'transparent',
      animation: !isNarrowViewport,
      animationDuration: 220,
      tooltip: {
        trigger: 'axis',
        backgroundColor: surface,
        borderColor: border,
        borderWidth: 1,
        textStyle: { color: textPrimary, fontSize: 12, fontFamily: 'Inter, sans-serif' },
        axisPointer: { type: 'line', lineStyle: { color: border, type: 'dashed' } }
      },
      grid: {
        top: 12,
        left: 10,
        right: 24,
        bottom: 4,
        containLabel: true
      },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: active.labels,
        axisLine: { lineStyle: { color: border } },
        axisTick: { show: false },
        axisLabel: { color: textSecondary, fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }
      },
      yAxis: {
        type: 'value',
        splitLine: { lineStyle: { color: borderSubtle, type: 'solid' } },
        axisLabel: { color: textSecondary, fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }
      },
      series: [
        {
          name: 'Critical',
          type: 'line',
          smooth: 0.3,
          showSymbol: false,
          lineStyle: { width: 2 },
          data: active.c,
          itemStyle: { color: colCrit },
          areaStyle: { color: this.theme.isDark() ? 'rgba(239,68,68,0.12)' : 'rgba(220,38,38,0.08)' }
        },
        {
          name: 'High',
          type: 'line',
          smooth: 0.3,
          showSymbol: false,
          lineStyle: { width: 2 },
          data: active.h,
          itemStyle: { color: colHigh }
        },
        {
          name: 'Medium',
          type: 'line',
          smooth: 0.3,
          showSymbol: false,
          lineStyle: { width: 1.75 },
          data: active.m,
          itemStyle: { color: colMed }
        },
        {
          name: 'Low',
          type: 'line',
          smooth: 0.3,
          showSymbol: false,
          lineStyle: { width: 1.5 },
          data: active.l,
          itemStyle: { color: colLow }
        }
      ]
    };

    this.chartInstance.setOption(option, true);
  }

  refreshTelemetry(): void {
    this.isRefreshing.set(true);
    setTimeout(() => {
      this.isRefreshing.set(false);
      this.lastUpdated.set(this.formatNowUtc());
      this.renderChartOptions();
      this.state.showToast('Telemetry Synchronized', 'Sysmon agent event buffers refreshed.', 'info');
    }, 350);
  }

  formatOsShort = formatOsShort;
  formatTimeOnly = formatLocalTimeOnly;
  formatCompact = formatCompactTimestamp;

  navigateToEndpoint(id: string): void {
    this.router.navigate(['/endpoints', id]);
  }

  filterByTechnique(techId: string): void {
    this.router.navigate(['/rules'], { queryParams: { tech: techId } });
  }

  formatCount(n: number): string {
    return n < 10 ? `0${n}` : `${n}`;
  }

  riskColor(score: number): string {
    if (score >= 70) return 'var(--sev-critical-text)';
    if (score >= 40) return 'var(--sev-medium-text)';
    return 'var(--sev-healthy-text)';
  }

  techBarColor(severity: string): string {
    return severity === 'Critical' ? 'var(--sev-critical-dot)' : 'var(--sev-high-dot)';
  }

  private formatNowUtc(): string {
    return formatLocalTimePart(new Date(), false);
  }
}
