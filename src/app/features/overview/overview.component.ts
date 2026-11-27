import { Component, inject, OnInit, AfterViewInit, OnDestroy, ElementRef, ViewChild } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule, Router } from '@angular/router';
import * as echarts from 'echarts';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { SeverityLevel } from '../../core/models/security.models';

@Component({
  selector: 'app-overview',
  standalone: true,
  imports: [CommonModule, RouterModule, IconComponent],
  template: `
    <div class="space-y-6">
      <!-- Page Header & Quick Status -->
      <div class="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#1a2538] pb-4">
        <div>
          <h1 class="text-xl font-bold text-slate-100 tracking-tight flex items-center gap-2.5">
            <app-icon name="layout-grid" [size]="22" classNames="text-sky-400"></app-icon>
            Security Operations Center (SOC) Overview
          </h1>
          <p class="text-xs text-slate-400 mt-1">
            Real-time Windows endpoint threat detection, Sigma rule evaluations, and forensic correlation telemetry.
          </p>
        </div>

        <div class="flex items-center gap-2.5">
          <button 
            (click)="refreshTelemetry()" 
            class="px-3 py-1.5 rounded-lg bg-[#0e1626] hover:bg-[#152238] border border-[#1e2d47] text-slate-200 text-xs font-medium flex items-center gap-2 transition-colors">
            <app-icon name="refresh-cw" [size]="13" [classNames]="isRefreshing ? 'animate-spin text-sky-400' : 'text-slate-400'"></app-icon>
            <span>Refresh State</span>
          </button>
          <a 
            routerLink="/incidents" 
            class="px-3.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold flex items-center gap-2 shadow-sm transition-colors">
            <app-icon name="alert-triangle" [size]="14"></app-icon>
            <span>Active Incidents ({{ state.criticalIncidentsCount() }})</span>
          </a>
        </div>
      </div>

      <!-- A. Summary Cards Grid (6 Metric Cards as Required) -->
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <!-- 1. Total Endpoints -->
        <div class="p-4 rounded-xl bg-[#0d1424] border border-[#1b263b] shadow-sm hover:border-slate-600/50 transition-all">
          <div class="flex items-center justify-between text-slate-400">
            <span class="text-xs font-medium">Total Endpoints</span>
            <div class="p-1.5 rounded-lg bg-slate-800 text-slate-300">
              <app-icon name="monitor" [size]="15"></app-icon>
            </div>
          </div>
          <div class="mt-2 flex items-baseline justify-between">
            <span class="text-2xl font-bold font-mono text-slate-100">{{ state.totalEndpoints() }}</span>
            <span class="text-[11px] text-emerald-400 font-medium flex items-center">100% agent</span>
          </div>
          <p class="text-[11px] text-slate-400 mt-1">Monitored Windows hosts</p>
        </div>

        <!-- 2. Online Endpoints -->
        <div class="p-4 rounded-xl bg-[#0d1424] border border-[#1b263b] shadow-sm hover:border-slate-600/50 transition-all">
          <div class="flex items-center justify-between text-slate-400">
            <span class="text-xs font-medium">Online Endpoints</span>
            <div class="p-1.5 rounded-lg bg-emerald-950/60 text-emerald-400 border border-emerald-800/40">
              <app-icon name="shield-check" [size]="15"></app-icon>
            </div>
          </div>
          <div class="mt-2 flex items-baseline justify-between">
            <span class="text-2xl font-bold font-mono text-emerald-400">{{ state.onlineEndpoints() }}</span>
            <span class="text-[11px] text-emerald-400 font-medium">87.5% healthy</span>
          </div>
          <p class="text-[11px] text-slate-400 mt-1">Heartbeat within 60s</p>
        </div>

        <!-- 3. Active Threats -->
        <div class="p-4 rounded-xl bg-[#0d1424] border border-[#1b263b] shadow-sm hover:border-slate-600/50 transition-all">
          <div class="flex items-center justify-between text-slate-400">
            <span class="text-xs font-medium">Active Threats</span>
            <div class="p-1.5 rounded-lg bg-amber-950/60 text-amber-400 border border-amber-800/40">
              <app-icon name="alert-triangle" [size]="15"></app-icon>
            </div>
          </div>
          <div class="mt-2 flex items-baseline justify-between">
            <span class="text-2xl font-bold font-mono text-amber-400">08</span>
            <span class="text-[11px] text-amber-400 font-medium">+2 this hour</span>
          </div>
          <p class="text-[11px] text-slate-400 mt-1">Requiring SOC triage</p>
        </div>

        <!-- 4. Critical Incidents -->
        <div class="p-4 rounded-xl bg-[#0d1424] border border-[#1b263b] shadow-sm hover:border-slate-600/50 transition-all">
          <div class="flex items-center justify-between text-slate-400">
            <span class="text-xs font-medium">Critical Incidents</span>
            <div class="p-1.5 rounded-lg bg-red-950/60 text-red-400 border border-red-800/40">
              <app-icon name="shield-alert" [size]="15"></app-icon>
            </div>
          </div>
          <div class="mt-2 flex items-baseline justify-between">
            <span class="text-2xl font-bold font-mono text-red-400">
              {{ state.criticalIncidentsCount() < 10 ? '0' + state.criticalIncidentsCount() : state.criticalIncidentsCount() }}
            </span>
            <span class="text-[11px] text-red-400 font-medium">Immediate</span>
          </div>
          <p class="text-[11px] text-slate-400 mt-1">Correlated intrusion chains</p>
        </div>

        <!-- 5. Events Collected Today -->
        <div class="p-4 rounded-xl bg-[#0d1424] border border-[#1b263b] shadow-sm hover:border-slate-600/50 transition-all">
          <div class="flex items-center justify-between text-slate-400">
            <span class="text-xs font-medium">Events Today</span>
            <div class="p-1.5 rounded-lg bg-sky-950/60 text-sky-400 border border-sky-800/40">
              <app-icon name="terminal" [size]="15"></app-icon>
            </div>
          </div>
          <div class="mt-2 flex items-baseline justify-between">
            <span class="text-2xl font-bold font-mono text-slate-100">
              {{ state.eventsCollectedToday() | number }}
            </span>
            <span class="text-[11px] text-sky-400 font-medium">Sysmon 15</span>
          </div>
          <p class="text-[11px] text-slate-400 mt-1">Windows telemetry logs</p>
        </div>

        <!-- 6. Detection Rules Active -->
        <div class="p-4 rounded-xl bg-[#0d1424] border border-[#1b263b] shadow-sm hover:border-slate-600/50 transition-all">
          <div class="flex items-center justify-between text-slate-400">
            <span class="text-xs font-medium">Sigma Rules Active</span>
            <div class="p-1.5 rounded-lg bg-sky-950/60 text-sky-400 border border-sky-800/40">
              <app-icon name="file-code" [size]="15"></app-icon>
            </div>
          </div>
          <div class="mt-2 flex items-baseline justify-between">
            <span class="text-2xl font-bold font-mono text-sky-300">42</span>
            <span class="text-[11px] text-emerald-400 font-medium">100% loaded</span>
          </div>
          <p class="text-[11px] text-slate-400 mt-1">MITRE ATT&amp;CK mapped</p>
        </div>
      </div>

      <!-- B. Interactive Threat Activity Chart (Apache ECharts) -->
      <div class="p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
          <div>
            <h2 class="text-sm font-semibold text-slate-100 tracking-wide flex items-center gap-2">
              <app-icon name="activity" [size]="16" classNames="text-sky-400"></app-icon>
              Threat Detection &amp; Severity Distribution Timeline
            </h2>
            <p class="text-xs text-slate-400 mt-0.5">
              Correlated telemetry alert volumes across severity tiers evaluated by the Sigma engine.
            </p>
          </div>

          <!-- Time Range Filter Tabs -->
          <div class="flex items-center bg-[#070b14] p-1 rounded-lg border border-[#1a2538] text-xs">
            <button 
              *ngFor="let tf of ['Last 24 Hours', 'Last 7 Days', 'Last 30 Days']"
              (click)="setTimeframe(tf)"
              [class.bg-sky-600]="selectedTimeframe === tf"
              [class.text-white]="selectedTimeframe === tf"
              [class.font-semibold]="selectedTimeframe === tf"
              [class.text-slate-300]="selectedTimeframe !== tf"
              class="px-2.5 py-1 rounded-md transition-all hover:text-white">
              {{ tf }}
            </button>
          </div>
        </div>

        <!-- ECharts DOM Container -->
        <div #threatChartContainer class="w-full h-72"></div>
      </div>

      <!-- Two Column Layout: Endpoint Health & MITRE ATT&CK Activity -->
      <div class="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <!-- C. Endpoint Health Status & Monitored Hosts (7 cols) -->
        <div class="lg:col-span-7 p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm flex flex-col justify-between">
          <div>
            <div class="flex items-center justify-between mb-3">
              <div>
                <h2 class="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <app-icon name="monitor" [size]="16" classNames="text-sky-400"></app-icon>
                  Monitored Windows Endpoints Status
                </h2>
                <p class="text-xs text-slate-400 mt-0.5">Top prioritized endpoints by computed threat risk score.</p>
              </div>
              <a routerLink="/endpoints" class="text-xs text-sky-400 hover:text-sky-300 font-medium flex items-center gap-1">
                <span>View all {{ state.totalEndpoints() }}</span>
                <app-icon name="chevron-right" [size]="14"></app-icon>
              </a>
            </div>

            <!-- Endpoint Status Summary Badges -->
            <div class="grid grid-cols-4 gap-2 mb-4">
              <div class="p-2 rounded-lg bg-emerald-950/30 border border-emerald-900/40 text-center">
                <span class="text-[10px] text-emerald-400 uppercase font-semibold">Online</span>
                <div class="text-base font-bold font-mono text-emerald-300">{{ state.onlineEndpoints() }}</div>
              </div>
              <div class="p-2 rounded-lg bg-red-950/30 border border-red-900/40 text-center">
                <span class="text-[10px] text-red-400 uppercase font-semibold">At Risk</span>
                <div class="text-base font-bold font-mono text-red-300">01</div>
              </div>
              <div class="p-2 rounded-lg bg-amber-950/30 border border-amber-900/40 text-center">
                <span class="text-[10px] text-amber-400 uppercase font-semibold">Under Investigation</span>
                <div class="text-base font-bold font-mono text-amber-300">01</div>
              </div>
              <div class="p-2 rounded-lg bg-slate-900/50 border border-slate-800 text-center">
                <span class="text-[10px] text-slate-400 uppercase font-semibold">Offline</span>
                <div class="text-base font-bold font-mono text-slate-300">{{ state.totalEndpoints() - state.onlineEndpoints() - 2 }}</div>
              </div>
            </div>

            <!-- Mini Endpoint Table -->
            <div class="overflow-x-auto">
              <table class="w-full text-left text-xs">
                <thead>
                  <tr class="border-b border-slate-800 text-slate-400 text-[11px] font-semibold tracking-wider">
                    <th class="pb-2.5">Hostname</th>
                    <th class="pb-2.5">IP Address</th>
                    <th class="pb-2.5">Operating System</th>
                    <th class="pb-2.5 text-center">Risk Score</th>
                    <th class="pb-2.5 text-right">Agent Status</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-800/60 font-mono">
                  <tr 
                    *ngFor="let ep of state.endpoints().slice(0, 5)" 
                    (click)="navigateToEndpoint(ep.id)"
                    class="hover:bg-slate-800/40 transition-colors cursor-pointer group">
                    <td class="py-2.5 font-semibold text-slate-200 group-hover:text-sky-300 flex items-center gap-2">
                      <span 
                        class="w-1.5 h-1.5 rounded-full" 
                        [ngClass]="ep.agentStatus === 'Online' ? 'bg-emerald-400' : (ep.agentStatus === 'At Risk' ? 'bg-red-400' : 'bg-amber-400')">
                      </span>
                      {{ ep.hostname }}
                    </td>
                    <td class="py-2.5 text-slate-400">{{ ep.ipAddress }}</td>
                    <td class="py-2.5 text-slate-300 font-sans truncate max-w-[150px]">{{ ep.os }}</td>
                    <td class="py-2.5 text-center">
                      <span 
                        class="px-2 py-0.5 rounded text-[11px] font-bold"
                        [ngClass]="ep.riskScore >= 80 ? 'bg-red-500/20 text-red-300 border border-red-500/30' : (ep.riskScore >= 50 ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30' : 'bg-slate-800 text-slate-300')">
                        {{ ep.riskScore }}
                      </span>
                    </td>
                    <td class="py-2.5 text-right">
                      <span 
                        class="px-2 py-0.5 rounded text-[10px] font-sans font-semibold"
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
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <!-- E. MITRE ATT&CK Activity Visualization (5 cols) -->
        <div class="lg:col-span-5 p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm flex flex-col justify-between">
          <div>
            <div class="flex items-center justify-between mb-2">
              <h2 class="text-sm font-semibold text-slate-100 flex items-center gap-2">
                <app-icon name="shield" [size]="16" classNames="text-sky-400"></app-icon>
                MITRE ATT&amp;CK Technique Hits
              </h2>
              <span class="text-[11px] text-slate-400">Tactics v14.1</span>
            </div>
            <p class="text-xs text-slate-400 mb-4">Frequency of attack techniques detected by active Sigma rules.</p>

            <div class="space-y-3">
              <div 
                *ngFor="let tech of mitreTechniques" 
                (click)="filterByTechnique(tech.id)"
                class="p-2.5 rounded-lg bg-[#080d17] border border-[#1a2538] hover:border-sky-500/40 transition-all cursor-pointer group">
                <div class="flex items-center justify-between text-xs mb-1.5">
                  <div class="flex items-center gap-2">
                    <span class="font-mono font-semibold text-sky-400 bg-sky-950/60 px-1.5 py-0.5 rounded border border-sky-800/40 text-[11px]">
                      {{ tech.id }}
                    </span>
                    <span class="text-slate-200 group-hover:text-sky-200 font-medium">{{ tech.name }}</span>
                  </div>
                  <span class="font-mono text-slate-300 font-bold text-xs">{{ tech.hits }} detections</span>
                </div>
                
                <!-- Progress bar indicating proportion -->
                <div class="w-full bg-slate-800 rounded-full h-1.5 overflow-hidden">
                  <div 
                    class="h-1.5 rounded-full transition-all duration-500"
                    [ngClass]="tech.color"
                    [style.width.%]="tech.percentage">
                  </div>
                </div>
                <div class="mt-1 flex justify-between text-[10px] text-slate-300">
                  <span>{{ tech.tactic }}</span>
                  <span class="group-hover:text-slate-300 transition-colors">Click to inspect Sigma rules &rarr;</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- D. Recent Security Incidents & Correlated Chains -->
      <div class="p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
        <div class="flex items-center justify-between mb-4">
          <div>
            <h2 class="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <app-icon name="alert-triangle" [size]="16" classNames="text-amber-400"></app-icon>
              Correlated Security Incidents
            </h2>
            <p class="text-xs text-slate-400 mt-0.5">Security incidents reconstructed from correlated Sysmon events.</p>
          </div>
          <a routerLink="/incidents" class="text-xs text-sky-400 hover:text-sky-300 font-medium flex items-center gap-1">
            <span>View all incidents</span>
            <app-icon name="chevron-right" [size]="14"></app-icon>
          </a>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs">
            <thead>
              <tr class="border-b border-slate-800 text-slate-400 text-[11px] font-semibold tracking-wider">
                <th class="pb-3">Incident ID</th>
                <th class="pb-3">Incident Title &amp; Root Hypothesis</th>
                <th class="pb-3">Endpoint</th>
                <th class="pb-3">Severity</th>
                <th class="pb-3">Correlated Events</th>
                <th class="pb-3">Detection Time</th>
                <th class="pb-3 text-right">Investigation Status</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-800/60 font-sans">
              <tr 
                *ngFor="let inc of state.incidents().slice(0, 4)" 
                [routerLink]="['/investigations', inc.id]"
                class="hover:bg-slate-800/40 transition-colors cursor-pointer group">
                <td class="py-3 font-mono font-bold text-sky-400 group-hover:underline">
                  {{ inc.incidentNumber }}
                </td>
                <td class="py-3 max-w-md">
                  <div class="font-semibold text-slate-100 group-hover:text-sky-200 transition-colors">{{ inc.title }}</div>
                  <div class="text-[11px] text-slate-400 line-clamp-1 mt-0.5">{{ inc.description }}</div>
                </td>
                <td class="py-3 font-mono text-slate-300">{{ inc.hostname }}</td>
                <td class="py-3">
                  <span 
                    class="px-2 py-0.5 rounded text-[11px] font-semibold font-mono"
                    [ngClass]="inc.severity === 'Critical' ? 'bg-red-500/20 text-red-300 border border-red-500/30' : 'bg-amber-500/20 text-amber-300 border border-amber-500/30'">
                    {{ inc.severity }}
                  </span>
                </td>
                <td class="py-3 font-mono text-slate-300">
                  <span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700/60">
                    {{ inc.correlatedEventIds.length }} events
                  </span>
                </td>
                <td class="py-3 text-slate-400 font-mono text-[11px]">{{ inc.firstObserved }}</td>
                <td class="py-3 text-right">
                  <span 
                    class="px-2.5 py-1 rounded-full text-[11px] font-semibold"
                    [ngClass]="{
                      'bg-sky-500/10 text-sky-400 border border-sky-500/20': inc.status === 'Investigating',
                      'bg-amber-500/10 text-amber-400 border border-amber-500/20': inc.status === 'New',
                      'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20': inc.status === 'Contained' || inc.status === 'Resolved'
                    }">
                    {{ inc.status }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- F. Additional Telemetry Stream & Top Triggered Sigma Rules -->
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <!-- Recent Raw Telemetry Events -->
        <div class="p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
          <div class="flex items-center justify-between mb-3">
            <h2 class="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <app-icon name="terminal" [size]="16" classNames="text-sky-400"></app-icon>
              Live Telemetry Feed (Sysmon)
            </h2>
            <a routerLink="/events" class="text-xs text-sky-400 hover:text-sky-300 font-medium">Explore all &rarr;</a>
          </div>

          <div class="space-y-2 max-h-64 overflow-y-auto pr-1">
            <div 
              *ngFor="let evt of state.events().slice(0, 5)" 
              class="p-2.5 rounded-lg bg-[#080d17] border border-[#1a2538] text-xs">
              <div class="flex items-center justify-between font-mono text-[11px] mb-1">
                <span class="text-slate-400">{{ evt.timestamp.split(' ')[1] }}</span>
                <span class="font-semibold text-slate-200">{{ evt.hostname }}</span>
                <span 
                  class="px-1.5 py-0.2 rounded text-[10px]"
                  [ngClass]="evt.severity === 'Critical' ? 'bg-red-500/20 text-red-300' : (evt.severity === 'High' ? 'bg-amber-500/20 text-amber-300' : 'bg-slate-800 text-slate-300')">
                  {{ evt.category }}
                </span>
              </div>
              <div class="font-mono text-slate-300 truncate text-[11px]">{{ evt.commandLine }}</div>
            </div>
          </div>
        </div>

        <!-- Top Frequently Triggered Sigma Rules -->
        <div class="p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
          <div class="flex items-center justify-between mb-3">
            <h2 class="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <app-icon name="file-code" [size]="16" classNames="text-indigo-400"></app-icon>
              Most Triggered Sigma Rules
            </h2>
            <a routerLink="/rules" class="text-xs text-sky-400 hover:text-sky-300 font-medium">View all 42 &rarr;</a>
          </div>

          <div class="space-y-2 max-h-64 overflow-y-auto pr-1">
            <div 
              *ngFor="let rule of state.rules().slice(0, 5)" 
              [routerLink]="['/rules']"
              class="p-2.5 rounded-lg bg-[#080d17] border border-[#1a2538] hover:border-slate-700 text-xs transition-colors cursor-pointer">
              <div class="flex items-center justify-between mb-1">
                <span class="font-mono text-sky-400 font-semibold text-[11px]">{{ rule.ruleId }}</span>
                <span class="font-mono text-slate-300 font-bold">{{ rule.triggerCount }} matches</span>
              </div>
              <div class="font-medium text-slate-200 truncate">{{ rule.title }}</div>
              <div class="mt-1 flex items-center justify-between text-[10px] text-slate-300">
                <span>{{ rule.mitreTechniqueId }} ({{ rule.mitreTactic }})</span>
                <span class="font-mono text-slate-400">{{ rule.logSource.split(' ')[0] }}</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  `
})
export class OverviewComponent implements OnInit, AfterViewInit, OnDestroy {
  state = inject(SecurityStateService);
  router = inject(Router);

  @ViewChild('threatChartContainer') chartElement!: ElementRef;
  private chartInstance: echarts.ECharts | null = null;

  isRefreshing: boolean = false;
  selectedTimeframe: string = 'Last 24 Hours';

  mitreTechniques = [
    { id: 'T1059.001', name: 'PowerShell Execution', tactic: 'Execution', hits: 42, percentage: 88, color: 'bg-red-500' },
    { id: 'T1055', name: 'Process Injection', tactic: 'Privilege Escalation', hits: 19, percentage: 40, color: 'bg-amber-500' },
    { id: 'T1547.001', name: 'Registry Run Keys', tactic: 'Persistence', hits: 27, percentage: 56, color: 'bg-indigo-500' },
    { id: 'T1003.001', name: 'LSASS Memory Dumping', tactic: 'Credential Access', hits: 14, percentage: 30, color: 'bg-rose-500' },
    { id: 'T1105', name: 'Ingress Tool Transfer', tactic: 'Command and Control', hits: 31, percentage: 65, color: 'bg-sky-500' }
  ];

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
    this.selectedTimeframe = tf;
    this.renderChartOptions();
  }

  renderChartOptions(): void {
    if (!this.chartInstance) return;

    const hours = ['00:00', '02:00', '04:00', '06:00', '08:00', '10:00', '12:00', '14:00', '16:00', '18:00', '20:00', '22:00'];
    const option: echarts.EChartsOption = {
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#0e1626',
        borderColor: '#253755',
        textStyle: { color: '#e2e8f0', fontSize: 12 },
        axisPointer: { type: 'cross', lineStyle: { color: '#334b73' } }
      },
      legend: {
        data: ['Critical', 'High', 'Medium', 'Low'],
        textStyle: { color: '#94a3b8', fontSize: 11 },
        top: 0,
        right: 10
      },
      grid: {
        top: '12%',
        left: '2%',
        right: '2%',
        bottom: '8%',
        containLabel: true
      },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: hours,
        axisLine: { lineStyle: { color: '#1e2d47' } },
        axisLabel: { color: '#64748b', fontSize: 11 }
      },
      yAxis: {
        type: 'value',
        splitLine: { lineStyle: { color: '#141d30', type: 'dashed' } },
        axisLabel: { color: '#64748b', fontSize: 11 }
      },
      series: [
        {
          name: 'Critical',
          type: 'line',
          smooth: true,
          data: [1, 0, 0, 2, 1, 6, 8, 4, 3, 2, 1, 2],
          itemStyle: { color: '#ef4444' },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: 'rgba(239, 68, 68, 0.35)' },
              { offset: 1, color: 'rgba(239, 68, 68, 0.0)' }
            ])
          }
        },
        {
          name: 'High',
          type: 'line',
          smooth: true,
          data: [2, 1, 1, 3, 5, 12, 14, 9, 7, 5, 3, 4],
          itemStyle: { color: '#f97316' },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: 'rgba(249, 115, 22, 0.25)' },
              { offset: 1, color: 'rgba(249, 115, 22, 0.0)' }
            ])
          }
        },
        {
          name: 'Medium',
          type: 'line',
          smooth: true,
          data: [5, 4, 3, 6, 11, 24, 28, 19, 16, 12, 8, 9],
          itemStyle: { color: '#f59e0b' }
        },
        {
          name: 'Low',
          type: 'line',
          smooth: true,
          data: [12, 9, 8, 14, 22, 45, 52, 38, 32, 28, 20, 22],
          itemStyle: { color: '#38bdf8' }
        }
      ]
    };

    this.chartInstance.setOption(option);
  }

  refreshTelemetry(): void {
    this.isRefreshing = true;
    setTimeout(() => {
      this.isRefreshing = false;
      this.renderChartOptions();
      this.state.showToast('Telemetry Synchronized', 'Sysmon agent event buffers successfully polled.', 'info');
    }, 700);
  }

  navigateToEndpoint(id: string): void {
    this.router.navigate(['/endpoints', id]);
  }

  filterByTechnique(techId: string): void {
    this.state.showToast('Technique Selected', `Inspecting Sigma detection rules mapping to ${techId}.`, 'info');
    this.router.navigate(['/rules'], { queryParams: { tech: techId } });
  }
}
