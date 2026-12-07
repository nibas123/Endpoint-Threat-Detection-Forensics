import { Component, inject, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ActivatedRoute, Router, RouterModule } from '@angular/router';
import { SecurityStateService } from '../../../core/services/security-state.service';
import { IconComponent } from '../../../shared/components/icon/icon.component';
import { StatusBadgeComponent } from '../../../shared/components/ui/status-badge.component';
import { SeverityBadgeComponent } from '../../../shared/components/ui/severity-badge.component';
import { TabsComponent, ArgusTabItem } from '../../../shared/components/ui/tabs.component';
import { EmptyStateComponent } from '../../../shared/components/ui/empty-state.component';
import { Endpoint, SecurityEvent, SecurityIncident } from '../../../core/models/security.models';

@Component({
  selector: 'app-endpoint-detail',
  standalone: true,
  imports: [
    CommonModule,
    RouterModule,
    IconComponent,
    StatusBadgeComponent,
    SeverityBadgeComponent,
    TabsComponent,
    EmptyStateComponent
  ],
  template: `
    <div *ngIf="endpoint; else notFound" class="space-y-5">
      <!-- Top Header & Containment Actions -->
      <div class="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-line">
        <div class="flex items-start gap-3">
          <a
            routerLink="/endpoints"
            title="Back to Endpoints"
            aria-label="Back to Endpoints"
            class="mt-0.5 min-h-[36px] min-w-[36px] inline-flex items-center justify-center rounded-md bg-surface hover:bg-surface-hover border border-line text-ink-secondary hover:text-ink-primary transition-colors">
            <app-icon name="chevron-left" [size]="15"></app-icon>
          </a>
          <div>
            <div class="flex flex-wrap items-center gap-2.5">
              <h1 class="text-xl font-semibold font-mono text-ink-primary tracking-tight">{{ endpoint.hostname }}</h1>
              <app-status-badge [status]="endpoint.agentStatus"></app-status-badge>
              <span
                *ngIf="endpoint.isIsolated"
                class="px-2 py-0.5 rounded text-[11px] font-mono font-semibold border"
                style="color: var(--sev-critical-text); background-color: var(--sev-critical-bg); border-color: var(--sev-critical-border);">
                ISOLATED
              </span>
            </div>
            <p class="text-xs font-mono text-ink-secondary mt-1">
              {{ endpoint.id }} &middot; {{ endpoint.ipAddress }} &middot; {{ endpoint.loggedInUser }}
            </p>
          </div>
        </div>

        <div class="flex flex-wrap items-center gap-2">
          <button
            type="button"
            (click)="isolateEndpoint()"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border text-xs font-medium transition-colors"
            style="color: var(--sev-critical-text); background-color: var(--sev-critical-bg); border-color: var(--sev-critical-border);">
            <app-icon name="shield-alert" [size]="13"></app-icon>
            <span>{{ endpoint.isIsolated ? 'Host Isolated (Simulated)' : 'Network Isolate Host' }}</span>
          </button>

          <button
            type="button"
            (click)="triggerForensicMemoryDump()"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors">
            <app-icon name="database" [size]="13"></app-icon>
            <span>Collect Volatile Artifacts</span>
          </button>
        </div>
      </div>

      <!-- Compact Resource & Risk Strip -->
      <div class="argus-panel grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-line">
        <div class="p-4">
          <div class="flex items-center justify-between text-[11px] text-ink-secondary">
            <span>Threat Risk Score</span>
            <span class="font-mono">Correlated</span>
          </div>
          <div class="mt-1.5 flex items-baseline gap-1.5">
            <span class="text-xl font-semibold font-mono tabular-nums" [style.color]="riskColor(endpoint.riskScore)">
              {{ endpoint.riskScore }}
            </span>
            <span class="text-xs font-mono text-ink-muted">/ 100</span>
          </div>
          <div class="w-full h-1 rounded-full bg-surface-secondary mt-2 overflow-hidden">
            <div class="h-full rounded-full" [style.width.%]="endpoint.riskScore" [style.backgroundColor]="riskBarColor(endpoint.riskScore)"></div>
          </div>
        </div>

        <div class="p-4">
          <div class="flex items-center justify-between text-[11px] text-ink-secondary">
            <span>CPU Utilization</span>
            <app-icon name="cpu" [size]="13" classNames="text-ink-muted"></app-icon>
          </div>
          <div class="mt-1.5 text-xl font-semibold font-mono text-ink-primary tabular-nums">{{ endpoint.cpuUsage }}%</div>
          <div class="w-full h-1 rounded-full bg-surface-secondary mt-2 overflow-hidden">
            <div class="h-full rounded-full bg-accent" [style.width.%]="endpoint.cpuUsage"></div>
          </div>
        </div>

        <div class="p-4">
          <div class="flex items-center justify-between text-[11px] text-ink-secondary">
            <span>Memory In Use</span>
            <app-icon name="activity" [size]="13" classNames="text-ink-muted"></app-icon>
          </div>
          <div class="mt-1.5 text-xl font-semibold font-mono text-ink-primary tabular-nums">{{ endpoint.ramUsage }}%</div>
          <div class="w-full h-1 rounded-full bg-surface-secondary mt-2 overflow-hidden">
            <div class="h-full rounded-full" style="background-color: var(--sev-low-dot);" [style.width.%]="endpoint.ramUsage"></div>
          </div>
        </div>

        <div class="p-4">
          <div class="flex items-center justify-between text-[11px] text-ink-secondary">
            <span>Associated Incidents</span>
            <app-icon name="alert-triangle" [size]="13" classNames="text-ink-muted"></app-icon>
          </div>
          <div class="mt-1.5 text-xl font-semibold font-mono text-ink-primary tabular-nums">{{ getAssociatedIncidents().length }}</div>
          <div class="text-[11px] text-ink-secondary mt-1">Correlated cases</div>
        </div>
      </div>

      <!-- Compact Tabs -->
      <app-tabs
        [tabs]="tabs"
        [activeTab]="activeTab"
        (tabChange)="activeTab = $event">
      </app-tabs>

      <!-- TAB 1: Overview -->
      <div *ngIf="activeTab === 'overview'" class="grid grid-cols-1 md:grid-cols-2 gap-5">
        <div class="argus-panel p-4">
          <h2 class="text-sm font-semibold text-ink-primary mb-3">System &amp; Hardware Profile</h2>
          <dl class="divide-y divide-line-subtle text-xs">
            <div class="py-2 flex justify-between gap-4">
              <dt class="text-ink-secondary">Operating System</dt>
              <dd class="font-medium text-ink-primary text-right">{{ endpoint.os }}</dd>
            </div>
            <div class="py-2 flex justify-between gap-4">
              <dt class="text-ink-secondary">Architecture</dt>
              <dd class="font-mono text-ink-primary">{{ endpoint.systemInfo.architecture }}</dd>
            </div>
            <div class="py-2 flex justify-between gap-4">
              <dt class="text-ink-secondary">Domain / Workgroup</dt>
              <dd class="font-mono text-ink-primary">{{ endpoint.systemInfo.domain }}</dd>
            </div>
            <div class="py-2 flex justify-between gap-4">
              <dt class="text-ink-secondary">System Uptime</dt>
              <dd class="font-mono text-ink-primary">{{ endpoint.systemInfo.uptime }}</dd>
            </div>
            <div class="py-2 flex justify-between gap-4">
              <dt class="text-ink-secondary">Disk Utilization</dt>
              <dd class="font-mono text-ink-primary tabular-nums">{{ endpoint.diskUsage }}%</dd>
            </div>
          </dl>
        </div>

        <div class="argus-panel p-4">
          <h2 class="text-sm font-semibold text-ink-primary mb-3">Telemetry Agent &amp; Sensor Status</h2>
          <dl class="divide-y divide-line-subtle text-xs">
            <div class="py-2 flex justify-between gap-4">
              <dt class="text-ink-secondary">ARGUS Agent Version</dt>
              <dd class="font-mono text-accent-text font-medium">{{ endpoint.agentVersion }}</dd>
            </div>
            <div class="py-2 flex justify-between gap-4">
              <dt class="text-ink-secondary">Sysmon Integration</dt>
              <dd class="font-mono text-ink-primary">{{ endpoint.systemInfo.sysmonVersion }}</dd>
            </div>
            <div class="py-2 flex justify-between gap-4">
              <dt class="text-ink-secondary">Last Heartbeat</dt>
              <dd class="font-mono text-ink-primary">{{ endpoint.lastHeartbeat }}</dd>
            </div>
            <div class="py-2 flex justify-between gap-4">
              <dt class="text-ink-secondary">Last Forensic Scan</dt>
              <dd class="font-mono text-ink-primary">{{ endpoint.systemInfo.lastScan }}</dd>
            </div>
            <div class="py-2 flex justify-between gap-4">
              <dt class="text-ink-secondary">Sigma Sensor State</dt>
              <dd class="font-mono font-medium" style="color: var(--sev-healthy-text);">Active (Simulated)</dd>
            </div>
          </dl>
        </div>
      </div>

      <!-- TAB 2: Running Processes -->
      <div *ngIf="activeTab === 'processes'" class="argus-table-wrap">
        <div class="px-4 py-2.5 border-b border-line bg-surface-secondary flex items-center justify-between">
          <span class="text-xs font-semibold text-ink-primary">Active Processes (Sysmon Event 1)</span>
          <span class="text-[11px] font-mono text-ink-secondary">{{ endpoint.runningProcesses.length }} processes</span>
        </div>
        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr>
                <th class="argus-th">PID</th>
                <th class="argus-th">PPID</th>
                <th class="argus-th">Process</th>
                <th class="argus-th">Command Line</th>
                <th class="argus-th">User</th>
                <th class="argus-th text-right">CPU</th>
                <th class="argus-th text-right">RAM</th>
                <th class="argus-th text-right">Assessment</th>
              </tr>
            </thead>
            <tbody>
              <tr
                *ngFor="let p of endpoint.runningProcesses"
                class="argus-tr"
                [style.backgroundColor]="p.isSuspicious ? 'var(--sev-critical-bg)' : ''">
                <td class="argus-td font-mono text-xs font-semibold text-accent-text">{{ p.pid }}</td>
                <td class="argus-td font-mono text-xs text-ink-secondary">{{ p.ppid }}</td>
                <td class="argus-td font-mono text-xs font-semibold" [style.color]="p.isSuspicious ? 'var(--sev-critical-text)' : 'var(--text-primary)'">
                  {{ p.name }}
                </td>
                <td class="argus-td font-mono text-[11.5px] text-ink-secondary max-w-md truncate">{{ p.commandLine }}</td>
                <td class="argus-td font-mono text-[11px] text-ink-secondary whitespace-nowrap">{{ p.user }}</td>
                <td class="argus-td font-mono text-xs text-right tabular-nums">{{ p.cpu }}%</td>
                <td class="argus-td font-mono text-xs text-right tabular-nums">{{ p.memory }}</td>
                <td class="argus-td text-right">
                  <app-severity-badge *ngIf="p.isSuspicious" severity="Critical"></app-severity-badge>
                  <span *ngIf="!p.isSuspicious" class="text-[11px] text-ink-muted">Verified</span>
                </td>
              </tr>
              <tr *ngIf="endpoint.runningProcesses.length === 0">
                <td colspan="8">
                  <app-empty-state icon="cpu" title="No running processes recorded"></app-empty-state>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- TAB 3: Network Connections -->
      <div *ngIf="activeTab === 'network'" class="argus-table-wrap">
        <div class="px-4 py-2.5 border-b border-line bg-surface-secondary flex items-center justify-between">
          <span class="text-xs font-semibold text-ink-primary">Network Sockets (Sysmon Event 3)</span>
          <span class="text-[11px] font-mono text-ink-secondary">{{ endpoint.networkConnections.length }} connections</span>
        </div>
        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr>
                <th class="argus-th">Protocol</th>
                <th class="argus-th">Local Endpoint</th>
                <th class="argus-th">Remote Endpoint</th>
                <th class="argus-th">Remote Host</th>
                <th class="argus-th">State</th>
                <th class="argus-th">PID / Process</th>
                <th class="argus-th text-right">Flag</th>
              </tr>
            </thead>
            <tbody>
              <tr
                *ngFor="let n of endpoint.networkConnections"
                class="argus-tr"
                [style.backgroundColor]="n.isSuspicious ? 'var(--sev-critical-bg)' : ''">
                <td class="argus-td font-mono text-xs font-semibold text-accent-text">{{ n.protocol }}</td>
                <td class="argus-td font-mono text-xs text-ink-secondary">{{ n.localAddress }}:{{ n.localPort }}</td>
                <td class="argus-td font-mono text-xs font-semibold" [style.color]="n.isSuspicious ? 'var(--sev-critical-text)' : 'var(--text-primary)'">
                  {{ n.remoteAddress }}:{{ n.remotePort }}
                </td>
                <td class="argus-td font-mono text-xs text-ink-secondary">{{ n.remoteHost || 'N/A' }}</td>
                <td class="argus-td font-mono text-[11px] text-ink-secondary">{{ n.state }}</td>
                <td class="argus-td font-mono text-xs text-ink-primary">{{ n.pid }} &middot; {{ n.processName }}</td>
                <td class="argus-td text-right">
                  <app-severity-badge *ngIf="n.isSuspicious" severity="Critical"></app-severity-badge>
                  <span *ngIf="!n.isSuspicious" class="text-[11px] text-ink-muted">Benign</span>
                </td>
              </tr>
              <tr *ngIf="endpoint.networkConnections.length === 0">
                <td colspan="7">
                  <app-empty-state icon="network" title="No active network connections"></app-empty-state>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- TAB 4: Security Events -->
      <div *ngIf="activeTab === 'events'" class="argus-table-wrap">
        <div class="px-4 py-2.5 border-b border-line bg-surface-secondary flex items-center justify-between">
          <span class="text-xs font-semibold text-ink-primary">Security Events for {{ endpoint.hostname }}</span>
          <span class="text-[11px] font-mono text-ink-secondary">{{ getEndpointEvents().length }} events</span>
        </div>
        <div class="divide-y divide-line-subtle">
          <div *ngFor="let evt of getEndpointEvents()" class="px-4 py-3 hover:bg-surface-hover transition-colors">
            <div class="flex flex-wrap items-center justify-between gap-2 mb-1">
              <div class="flex items-center gap-2">
                <span class="font-mono text-[11px] text-ink-secondary">{{ evt.timestamp }}</span>
                <span class="font-mono text-xs font-semibold text-accent-text">Event {{ evt.eventId }}</span>
                <span class="px-1.5 py-0.2 rounded text-[10.5px] bg-surface-secondary border border-line text-ink-secondary">
                  {{ evt.category }}
                </span>
              </div>
              <app-severity-badge [severity]="evt.severity"></app-severity-badge>
            </div>
            <div class="font-mono text-xs text-ink-primary break-all mt-1">{{ evt.commandLine }}</div>
            <div *ngIf="evt.associatedRuleName" class="text-[11px] text-accent-text mt-1 font-mono">
              Rule: {{ evt.associatedRuleId }} &middot; {{ evt.associatedRuleName }}
            </div>
          </div>

          <app-empty-state
            *ngIf="getEndpointEvents().length === 0"
            icon="terminal"
            title="No telemetry events captured for this host">
          </app-empty-state>
        </div>
      </div>

      <!-- TAB 5: Associated Incidents -->
      <div *ngIf="activeTab === 'incidents'" class="argus-table-wrap">
        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr>
                <th class="argus-th">Incident ID</th>
                <th class="argus-th">Title</th>
                <th class="argus-th">Severity</th>
                <th class="argus-th text-center">Events</th>
                <th class="argus-th text-right">Status</th>
              </tr>
            </thead>
            <tbody>
              <tr
                *ngFor="let inc of getAssociatedIncidents()"
                [routerLink]="['/investigations', inc.id]"
                class="argus-tr cursor-pointer">
                <td class="argus-td font-mono text-xs font-semibold text-accent-text whitespace-nowrap">{{ inc.incidentNumber }}</td>
                <td class="argus-td">
                  <div class="text-xs font-medium text-ink-primary">{{ inc.title }}</div>
                  <div class="text-[11px] text-ink-secondary truncate max-w-md">{{ inc.description }}</div>
                </td>
                <td class="argus-td"><app-severity-badge [severity]="inc.severity"></app-severity-badge></td>
                <td class="argus-td text-center font-mono text-xs">{{ inc.correlatedEventIds.length }}</td>
                <td class="argus-td text-right"><app-status-badge [status]="inc.status"></app-status-badge></td>
              </tr>
              <tr *ngIf="getAssociatedIncidents().length === 0">
                <td colspan="5">
                  <app-empty-state icon="shield-check" title="No correlated security incidents for this host"></app-empty-state>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <ng-template #notFound>
      <div class="argus-panel p-8">
        <app-empty-state
          icon="monitor"
          title="Endpoint not found"
          description="The requested host identifier does not exist in the fleet inventory."
          actionLabel="Return to Endpoints"
          (action)="goBackToEndpoints()">
        </app-empty-state>
      </div>
    </ng-template>
  `
})
export class EndpointDetailComponent implements OnInit {
  route = inject(ActivatedRoute);
  router = inject(Router);
  state = inject(SecurityStateService);

  endpoint: Endpoint | undefined;
  activeTab = 'overview';

  tabs: ArgusTabItem[] = [
    { id: 'overview', label: 'Overview', icon: 'server' },
    { id: 'processes', label: 'Running Processes', icon: 'cpu' },
    { id: 'network', label: 'Network Connections', icon: 'network' },
    { id: 'events', label: 'Security Events', icon: 'terminal' },
    { id: 'incidents', label: 'Associated Incidents', icon: 'alert-triangle' }
  ];

  ngOnInit(): void {
    this.route.paramMap.subscribe(params => {
      const id = params.get('id');
      if (id) {
        this.endpoint = this.state.getEndpointById(id);
        if (this.endpoint) {
          this.tabs = [
            { id: 'overview', label: 'Overview', icon: 'server' },
            { id: 'processes', label: 'Running Processes', icon: 'cpu', count: this.endpoint.runningProcesses.length },
            { id: 'network', label: 'Network Connections', icon: 'network', count: this.endpoint.networkConnections.length },
            { id: 'events', label: 'Security Events', icon: 'terminal', count: this.getEndpointEvents().length },
            { id: 'incidents', label: 'Associated Incidents', icon: 'alert-triangle', count: this.getAssociatedIncidents().length }
          ];
        }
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

  riskColor(score: number): string {
    if (score >= 70) return 'var(--sev-critical-text)';
    if (score >= 30) return 'var(--sev-medium-text)';
    return 'var(--sev-healthy-text)';
  }

  riskBarColor(score: number): string {
    if (score >= 70) return 'var(--sev-critical-dot)';
    if (score >= 30) return 'var(--sev-medium-dot)';
    return 'var(--sev-healthy-dot)';
  }

  isolateEndpoint(): void {
    if (!this.endpoint) return;
    const updated: Endpoint = { ...this.endpoint, isIsolated: true };
    this.state.updateEndpoint(updated);
    this.endpoint = updated;
    this.state.showToast('Host Network Isolated', `${this.endpoint.hostname} isolated in simulated policy driver.`, 'warning');
  }

  triggerForensicMemoryDump(): void {
    if (!this.endpoint) return;
    this.state.showToast('Volatile Artifacts Requested', `Simulated memory acquisition queued for ${this.endpoint.hostname}.`, 'info');
  }

  goBackToEndpoints(): void {
    this.router.navigate(['/endpoints']);
  }
}
