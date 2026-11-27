import { Component, inject, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ActivatedRoute, RouterModule, Router } from '@angular/router';
import { SecurityStateService } from '../../../core/services/security-state.service';
import { IconComponent } from '../../../shared/components/icon/icon.component';
import { Endpoint, SecurityEvent, SecurityIncident } from '../../../core/models/security.models';

@Component({
  selector: 'app-endpoint-detail',
  standalone: true,
  imports: [CommonModule, RouterModule, IconComponent],
  template: `
    <div *ngIf="endpoint" class="space-y-6">
      <!-- Breadcrumb & Navigation Back -->
      <div class="flex items-center justify-between border-b border-[#1a2538] pb-4">
        <div class="flex items-center gap-3">
          <a routerLink="/endpoints" class="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 transition-colors">
            <app-icon name="chevron-right" [size]="14" classNames="rotate-180"></app-icon>
          </a>
          <div>
            <div class="flex items-center gap-2">
              <h1 class="text-xl font-bold font-mono text-slate-100 tracking-tight">{{ endpoint.hostname }}</h1>
              <span 
                class="px-2 py-0.5 rounded text-[10px] font-semibold"
                [ngClass]="{
                  'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20': endpoint.agentStatus === 'Online',
                  'bg-red-500/10 text-red-400 border border-red-500/20': endpoint.agentStatus === 'At Risk',
                  'bg-amber-500/10 text-amber-400 border border-amber-500/20': endpoint.agentStatus === 'Under Investigation',
                  'bg-slate-800 text-slate-400': endpoint.agentStatus === 'Offline'
                }">
                {{ endpoint.agentStatus }}
              </span>
            </div>
            <p class="text-xs text-slate-400 font-mono mt-0.5">{{ endpoint.id }} &bull; {{ endpoint.ipAddress }} &bull; Logged in: {{ endpoint.loggedInUser }}</p>
          </div>
        </div>

        <div class="flex items-center gap-2.5">
          <button 
            (click)="isolateEndpoint()"
            class="px-3.5 py-1.5 rounded-lg bg-red-600/20 hover:bg-red-600/30 border border-red-500/40 text-red-300 text-xs font-semibold flex items-center gap-1.5 transition-colors">
            <app-icon name="shield-alert" [size]="14"></app-icon>
            <span>Network Isolate Host</span>
          </button>
          <button 
            (click)="triggerForensicMemoryDump()"
            class="px-3.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold flex items-center gap-1.5 transition-colors">
            <app-icon name="database" [size]="14"></app-icon>
            <span>Collect Volatile Artifacts</span>
          </button>
        </div>
      </div>

      <!-- High-Level Metric Tiles -->
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <!-- Threat Risk Score -->
        <div class="p-4 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
          <div class="flex items-center justify-between text-xs text-slate-400 mb-1">
            <span>Threat Risk Score</span>
            <span class="font-mono text-[11px]">Sysmon Correlated</span>
          </div>
          <div class="flex items-baseline gap-2">
            <span 
              class="text-3xl font-extrabold font-mono"
              [ngClass]="endpoint.riskScore >= 70 ? 'text-red-400' : (endpoint.riskScore >= 30 ? 'text-amber-400' : 'text-emerald-400')">
              {{ endpoint.riskScore }}
            </span>
            <span class="text-xs text-slate-400">/ 100</span>
          </div>
          <div class="w-full bg-slate-800 h-1.5 rounded-full mt-2 overflow-hidden">
            <div 
              class="h-full rounded-full transition-all duration-700"
              [ngClass]="endpoint.riskScore >= 70 ? 'bg-red-500' : (endpoint.riskScore >= 30 ? 'bg-amber-500' : 'bg-emerald-500')"
              [style.width.%]="endpoint.riskScore">
            </div>
          </div>
        </div>

        <!-- CPU Usage Gauge -->
        <div class="p-4 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
          <div class="flex items-center justify-between text-xs text-slate-400 mb-1">
            <span>CPU Utilization</span>
            <app-icon name="cpu" [size]="14" classNames="text-sky-400"></app-icon>
          </div>
          <div class="text-2xl font-bold font-mono text-slate-100">{{ endpoint.cpuUsage }}%</div>
          <div class="w-full bg-slate-800 h-1.5 rounded-full mt-2 overflow-hidden">
            <div class="h-full bg-sky-500 rounded-full" [style.width.%]="endpoint.cpuUsage"></div>
          </div>
        </div>

        <!-- RAM Usage Gauge -->
        <div class="p-4 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
          <div class="flex items-center justify-between text-xs text-slate-400 mb-1">
            <span>RAM In Use</span>
            <app-icon name="activity" [size]="14" classNames="text-indigo-400"></app-icon>
          </div>
          <div class="text-2xl font-bold font-mono text-slate-100">{{ endpoint.ramUsage }}%</div>
          <div class="w-full bg-slate-800 h-1.5 rounded-full mt-2 overflow-hidden">
            <div class="h-full bg-indigo-500 rounded-full" [style.width.%]="endpoint.ramUsage"></div>
          </div>
        </div>

        <!-- Active Incidents -->
        <div class="p-4 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
          <div class="flex items-center justify-between text-xs text-slate-400 mb-1">
            <span>Associated Incidents</span>
            <app-icon name="alert-triangle" [size]="14" classNames="text-amber-400"></app-icon>
          </div>
          <div class="text-2xl font-bold font-mono text-slate-100">{{ getAssociatedIncidents().length }}</div>
          <p class="text-[11px] text-slate-400 mt-1">Requiring forensic timeline review</p>
        </div>
      </div>

      <!-- Navigation Tabs -->
      <div class="border-b border-slate-800 flex items-center gap-2 text-xs font-medium">
        <button 
          *ngFor="let tab of tabs" 
          (click)="activeTab = tab.id"
          [class]="activeTab === tab.id ? 'bg-sky-500/15 text-sky-300 border border-sky-500/40' : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40 border border-transparent'"
          class="px-3.5 py-2 rounded-lg transition-all flex items-center gap-2">
          <app-icon [name]="tab.icon" [size]="14"></app-icon>
          <span>{{ tab.label }}</span>
        </button>
      </div>

      <!-- TAB 1: System Overview & Telemetry Details -->
      <div *ngIf="activeTab === 'overview'" class="space-y-6">
        <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
          <!-- Hardware & OS Details Card -->
          <div class="p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
            <h3 class="text-sm font-semibold text-slate-100 mb-3 flex items-center gap-2">
              <app-icon name="server" [size]="16" classNames="text-sky-400"></app-icon>
              Hardware &amp; Operating System Specifications
            </h3>
            <div class="space-y-2 text-xs">
              <div class="flex justify-between py-1.5 border-b border-slate-800/80">
                <span class="text-slate-400">Operating System</span>
                <span class="text-slate-200 font-medium font-sans">{{ endpoint.os }}</span>
              </div>
              <div class="flex justify-between py-1.5 border-b border-slate-800/80">
                <span class="text-slate-400">Architecture</span>
                <span class="text-slate-200 font-mono">{{ endpoint.systemInfo.architecture }}</span>
              </div>
              <div class="flex justify-between py-1.5 border-b border-slate-800/80">
                <span class="text-slate-400">Active Domain / Workgroup</span>
                <span class="text-slate-200 font-mono">{{ endpoint.systemInfo.domain }}</span>
              </div>
              <div class="flex justify-between py-1.5 border-b border-slate-800/80">
                <span class="text-slate-400">System Uptime</span>
                <span class="text-slate-200 font-mono">{{ endpoint.systemInfo.uptime }}</span>
              </div>
              <div class="flex justify-between py-1.5">
                <span class="text-slate-400">Disk Storage Utilization</span>
                <span class="text-slate-200 font-mono">{{ endpoint.diskUsage }}% utilized</span>
              </div>
            </div>
          </div>

          <!-- Sysmon Agent & EDR Configuration -->
          <div class="p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm">
            <h3 class="text-sm font-semibold text-slate-100 mb-3 flex items-center gap-2">
              <app-icon name="shield-check" [size]="16" classNames="text-emerald-400"></app-icon>
              Security Telemetry Agent Configuration
            </h3>
            <div class="space-y-2 text-xs">
              <div class="flex justify-between py-1.5 border-b border-slate-800/80">
                <span class="text-slate-400">ARGUS Sensor Version</span>
                <span class="text-sky-400 font-mono font-medium">{{ endpoint.agentVersion }}</span>
              </div>
              <div class="flex justify-between py-1.5 border-b border-slate-800/80">
                <span class="text-slate-400">Sysmon Integration</span>
                <span class="text-emerald-400 font-mono font-medium">{{ endpoint.systemInfo.sysmonVersion }}</span>
              </div>
              <div class="flex justify-between py-1.5 border-b border-slate-800/80">
                <span class="text-slate-400">Last Telemetry Heartbeat</span>
                <span class="text-slate-200 font-mono">{{ endpoint.lastHeartbeat }}</span>
              </div>
              <div class="flex justify-between py-1.5 border-b border-slate-800/80">
                <span class="text-slate-400">Last Forensic Memory Scan</span>
                <span class="text-slate-200 font-mono">{{ endpoint.systemInfo.lastScan }}</span>
              </div>
              <div class="flex justify-between py-1.5">
                <span class="text-slate-400">Sigma Rule Engine Status</span>
                <span class="text-emerald-400 font-semibold font-mono">100% Active (Realtime Interception)</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- TAB 2: Running Processes -->
      <div *ngIf="activeTab === 'processes'" class="space-y-4">
        <div class="rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm overflow-hidden">
          <div class="p-4 border-b border-slate-800 flex items-center justify-between">
            <h3 class="text-xs font-semibold text-slate-100 flex items-center gap-2">
              <app-icon name="cpu" [size]="15" classNames="text-sky-400"></app-icon>
              Active Process Telemetry (Sysmon Event 1 Hook)
            </h3>
            <span class="text-[11px] text-slate-400 font-mono">{{ endpoint.runningProcesses.length }} running processes</span>
          </div>

          <div class="overflow-x-auto">
            <table class="w-full text-left text-xs">
              <thead>
                <tr class="bg-[#080d17] border-b border-slate-800 text-slate-400 text-[11px] font-semibold">
                  <th class="py-2.5 px-3">PID</th>
                  <th class="py-2.5 px-3">PPID</th>
                  <th class="py-2.5 px-3">Process Name</th>
                  <th class="py-2.5 px-3">Command Line</th>
                  <th class="py-2.5 px-3">User</th>
                  <th class="py-2.5 px-3">CPU</th>
                  <th class="py-2.5 px-3">RAM</th>
                  <th class="py-2.5 px-3 text-right">Threat Flag</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-slate-800/60 font-mono">
                <tr 
                  *ngFor="let p of endpoint.runningProcesses" 
                  [ngClass]="p.isSuspicious ? 'bg-red-500/10' : 'hover:bg-slate-800/40'"
                  class="transition-colors">
                  <td class="py-2.5 px-3 font-bold text-sky-400">{{ p.pid }}</td>
                  <td class="py-2.5 px-3 text-slate-400">{{ p.ppid }}</td>
                  <td class="py-2.5 px-3 font-semibold" [ngClass]="p.isSuspicious ? 'text-red-400' : 'text-slate-200'">
                    {{ p.name }}
                  </td>
                  <td class="py-2.5 px-3 text-slate-300 truncate max-w-xs font-mono text-[11px]">
                    {{ p.commandLine }}
                  </td>
                  <td class="py-2.5 px-3 text-slate-400 text-[11px]">{{ p.user }}</td>
                  <td class="py-2.5 px-3 text-slate-300">{{ p.cpu }}%</td>
                  <td class="py-2.5 px-3 text-slate-300">{{ p.memory }}</td>
                  <td class="py-2.5 px-3 text-right font-sans">
                    <span 
                      *ngIf="p.isSuspicious" 
                      class="px-2 py-0.5 rounded bg-red-500/20 text-red-300 border border-red-500/40 text-[10px] font-bold">
                      SUSPICIOUS
                    </span>
                    <span *ngIf="!p.isSuspicious" class="text-slate-400 text-[10px]">
                      Verified
                    </span>
                  </td>
                </tr>

                <tr *ngIf="endpoint.runningProcesses.length === 0">
                  <td colspan="8" class="py-8 text-center text-slate-400 text-xs font-sans">
                    No active processes hooked on this endpoint.
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <!-- TAB 3: Network Connections -->
      <div *ngIf="activeTab === 'network'" class="space-y-4">
        <div class="rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm overflow-hidden">
          <div class="p-4 border-b border-slate-800 flex items-center justify-between">
            <h3 class="text-xs font-semibold text-slate-100 flex items-center gap-2">
              <app-icon name="network" [size]="15" classNames="text-sky-400"></app-icon>
              Active Network Sockets (Sysmon Event 3 Hook)
            </h3>
            <span class="text-[11px] text-slate-400 font-mono">{{ endpoint.networkConnections.length }} sockets</span>
          </div>

          <div class="overflow-x-auto">
            <table class="w-full text-left text-xs font-mono">
              <thead>
                <tr class="bg-[#080d17] border-b border-slate-800 text-slate-400 text-[11px] font-semibold">
                  <th class="py-2.5 px-3">Proto</th>
                  <th class="py-2.5 px-3">Local Address</th>
                  <th class="py-2.5 px-3">Remote Address</th>
                  <th class="py-2.5 px-3">Remote Host / Domain</th>
                  <th class="py-2.5 px-3">Socket State</th>
                  <th class="py-2.5 px-3">PID</th>
                  <th class="py-2.5 px-3">Process</th>
                  <th class="py-2.5 px-3 text-right">Inspection</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-slate-800/60">
                <tr 
                  *ngFor="let n of endpoint.networkConnections" 
                  [ngClass]="n.isSuspicious ? 'bg-red-500/10' : 'hover:bg-slate-800/40'"
                  class="transition-colors">
                  <td class="py-2.5 px-3 font-bold text-sky-400">{{ n.protocol }}</td>
                  <td class="py-2.5 px-3 text-slate-300">{{ n.localAddress }}:{{ n.localPort }}</td>
                  <td class="py-2.5 px-3 font-bold" [ngClass]="n.isSuspicious ? 'text-red-400' : 'text-slate-200'">
                    {{ n.remoteAddress }}:{{ n.remotePort }}
                  </td>
                  <td class="py-2.5 px-3 text-slate-300">{{ n.remoteHost || 'N/A' }}</td>
                  <td class="py-2.5 px-3 text-slate-400 text-[11px]">{{ n.state }}</td>
                  <td class="py-2.5 px-3 text-slate-400">{{ n.pid }}</td>
                  <td class="py-2.5 px-3 text-slate-200">{{ n.processName }}</td>
                  <td class="py-2.5 px-3 text-right font-sans">
                    <span 
                      *ngIf="n.isSuspicious" 
                      class="px-2 py-0.5 rounded bg-red-500/20 text-red-300 border border-red-500/40 text-[10px] font-bold">
                      C2 THREAT
                    </span>
                    <span *ngIf="!n.isSuspicious" class="text-slate-400 text-[10px]">
                      Benign
                    </span>
                  </td>
                </tr>

                <tr *ngIf="endpoint.networkConnections.length === 0">
                  <td colspan="8" class="py-8 text-center text-slate-400 text-xs font-sans">
                    No active remote socket connections reported.
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <!-- TAB 4: Associated Incidents -->
      <div *ngIf="activeTab === 'incidents'" class="space-y-4">
        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div 
            *ngFor="let inc of getAssociatedIncidents()"
            [routerLink]="['/investigations', inc.id]"
            class="p-4 rounded-xl bg-[#0c1322] border border-[#1b263b] hover:border-sky-500/50 shadow-sm transition-all cursor-pointer group">
            <div class="flex items-center justify-between text-xs mb-2">
              <span class="font-mono font-bold text-sky-400 group-hover:underline">{{ inc.incidentNumber }}</span>
              <span 
                class="px-2 py-0.5 rounded text-[10px] font-semibold"
                [ngClass]="inc.severity === 'Critical' ? 'bg-red-500/20 text-red-300' : 'bg-amber-500/20 text-amber-300'">
                {{ inc.severity }}
              </span>
            </div>
            <h4 class="text-sm font-semibold text-slate-100 group-hover:text-sky-200">{{ inc.title }}</h4>
            <p class="text-xs text-slate-400 mt-1 line-clamp-2">{{ inc.description }}</p>
            <div class="mt-3 pt-3 border-t border-slate-800 flex items-center justify-between text-[11px] text-slate-400">
              <span>{{ inc.correlatedEventIds.length }} correlated events</span>
              <span class="text-sky-400 font-medium group-hover:translate-x-0.5 transition-transform">Inspect forensic timeline &rarr;</span>
            </div>
          </div>

          <div *ngIf="getAssociatedIncidents().length === 0" class="col-span-2 p-8 text-center text-slate-400 text-xs bg-[#0c1322] rounded-xl border border-[#1b263b]">
            No correlated security incidents currently recorded for this endpoint.
          </div>
        </div>
      </div>

      <!-- TAB 5: Raw Telemetry Events -->
      <div *ngIf="activeTab === 'events'" class="space-y-4">
        <div class="rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm overflow-hidden">
          <div class="p-3.5 border-b border-slate-800 flex items-center justify-between">
            <h3 class="text-xs font-semibold text-slate-100">Telemetry Events Filtered to {{ endpoint.hostname }}</h3>
            <span class="text-[11px] font-mono text-slate-400">{{ getEndpointEvents().length }} events captured</span>
          </div>

          <div class="divide-y divide-slate-800/60 font-mono text-xs">
            <div *ngFor="let evt of getEndpointEvents()" class="p-3 hover:bg-slate-800/40 transition-colors">
              <div class="flex items-center justify-between text-[11px] mb-1">
                <span class="text-slate-400">{{ evt.timestamp }}</span>
                <span class="text-sky-400 font-semibold font-sans">{{ evt.category }} (Event ID: {{ evt.eventId }})</span>
                <span 
                  class="px-2 py-0.5 rounded text-[10px] font-sans font-semibold"
                  [ngClass]="evt.severity === 'Critical' ? 'bg-red-500/20 text-red-300' : (evt.severity === 'High' ? 'bg-amber-500/20 text-amber-300' : 'bg-slate-800 text-slate-300')">
                  {{ evt.severity }}
                </span>
              </div>
              <div class="text-slate-200 text-xs break-all mt-1">{{ evt.commandLine }}</div>
              <div *ngIf="evt.associatedRuleName" class="mt-1 text-[11px] text-amber-400 font-sans">
                Triggered Rule: {{ evt.associatedRuleName }} ({{ evt.associatedRuleId }})
              </div>
            </div>

            <div *ngIf="getEndpointEvents().length === 0" class="p-8 text-center text-slate-400 text-xs font-sans">
              No recent events logged for this host.
            </div>
          </div>
        </div>
      </div>
    </div>
  `
})
export class EndpointDetailComponent implements OnInit {
  route = inject(ActivatedRoute);
  router = inject(Router);
  state = inject(SecurityStateService);

  endpoint: Endpoint | undefined;
  activeTab: string = 'overview';

  tabs = [
    { id: 'overview', label: 'Overview & Health', icon: 'server' },
    { id: 'processes', label: 'Running Processes', icon: 'cpu' },
    { id: 'network', label: 'Network Sockets', icon: 'network' },
    { id: 'incidents', label: 'Associated Incidents', icon: 'alert-triangle' },
    { id: 'events', label: 'Telemetry Events', icon: 'terminal' }
  ];

  ngOnInit(): void {
    this.route.paramMap.subscribe(params => {
      const id = params.get('id');
      if (id) {
        this.endpoint = this.state.getEndpointById(id);
      }
    });
  }

  getAssociatedIncidents(): SecurityIncident[] {
    if (!this.endpoint) return [];
    return this.state.incidents().filter(i => i.endpointId === this.endpoint?.id || i.hostname === this.endpoint?.hostname);
  }

  getEndpointEvents(): SecurityEvent[] {
    if (!this.endpoint) return [];
    return this.state.events().filter(e => e.endpointId === this.endpoint?.id || e.hostname === this.endpoint?.hostname);
  }

  isolateEndpoint(): void {
    if (!this.endpoint) return;
    this.state.showToast('Host Network Isolated', `${this.endpoint.hostname} firewalled via host filtering driver.`, 'error');
  }

  triggerForensicMemoryDump(): void {
    if (!this.endpoint) return;
    this.state.showToast('Volatile Artifacts Requested', `Memory image acquisition scheduled for ${this.endpoint.hostname}.`, 'info');
  }
}


