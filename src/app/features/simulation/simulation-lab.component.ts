import { Component, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { SeverityBadgeComponent } from '../../shared/components/ui/severity-badge.component';
import { EmptyStateComponent } from '../../shared/components/ui/empty-state.component';
import { SimulationScenario } from '../../core/models/security.models';

@Component({
  selector: 'app-simulation-lab',
  standalone: true,
  imports: [CommonModule, RouterModule, FormsModule, IconComponent, SeverityBadgeComponent, EmptyStateComponent],
  template: `
    <div class="space-y-5">
      <!-- Lab Header -->
      <div class="flex flex-col lg:flex-row lg:items-end justify-between gap-3 pb-4 border-b border-line">
        <div>
          <div class="flex items-center gap-2">
            <h1 class="text-[22px] font-semibold text-ink-primary tracking-tight leading-tight">
              Telemetry Replay &amp; Sensor Validation
            </h1>
            <span class="px-2 py-0.5 rounded text-[10.5px] font-mono bg-accent-soft border border-accent-border text-accent-text">
              Sigma Pipeline
            </span>
          </div>
          <p class="text-[13px] text-ink-secondary mt-1">
            Replay endpoint telemetry sequences to validate active Sigma detection rules, incident correlation, and SHA-512 evidence archival.
          </p>
        </div>

        <div class="flex flex-wrap items-center gap-2 self-start lg:self-auto">
          <button
            type="button"
            (click)="state.launchTwoAttackSequence()"
            [disabled]="state.isSimulating()"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors disabled:opacity-50 disabled:cursor-not-allowed">
            <app-icon name="play" [size]="13"></app-icon>
            <span>{{ state.isRunningBatchAttacks() ? 'Running Dual Sequence...' : 'Run Both Attacks (1 + 2)' }}</span>
          </button>

          <a
            routerLink="/"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-surface hover:bg-surface-hover border border-line text-ink-primary text-xs font-medium transition-colors">
            <app-icon name="layout-grid" [size]="13" classNames="text-ink-secondary"></app-icon>
            <span>Return to Overview</span>
          </a>
        </div>
      </div>

      <!-- Scenario Selector Strip (5 Scenarios) -->
      <div class="space-y-2">
        <div class="flex items-center justify-between text-xs text-ink-secondary">
          <span class="font-semibold uppercase tracking-wider text-[11px]">Select Telemetry Sequence</span>
          <span class="font-mono text-[11px]">5 Sequences Available</span>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-5 gap-3">
          <button
            *ngFor="let sc of state.scenarios()"
            type="button"
            (click)="selectScenario(sc.id)"
            class="p-3.5 rounded-md border text-left transition-colors flex flex-col justify-between gap-2.5"
            [ngClass]="
              state.activeScenarioId() === sc.id
                ? 'bg-accent-soft border-accent text-ink-primary'
                : 'bg-surface border-line hover:bg-surface-hover text-ink-primary'
            ">
            <div>
              <div class="flex items-center justify-between gap-2 mb-1.5">
                <span class="font-mono text-[11px] font-semibold text-accent-text">{{ sc.id }}</span>
                <app-severity-badge [severity]="sc.expectedSeverity"></app-severity-badge>
              </div>
              <div class="text-xs font-semibold text-ink-primary line-clamp-2 leading-snug">{{ sc.name }}</div>
            </div>
            <div class="pt-2 border-t border-line-subtle text-[10.5px] font-mono text-ink-secondary space-y-0.5 w-full">
              <div class="truncate">Host: <span class="text-ink-primary">{{ sc.targetHostname }}</span></div>
              <div class="truncate text-accent-text">{{ sc.mitreTechnique }}</div>
            </div>
          </button>
        </div>
      </div>

      <!-- Playback Controls & Progress Bar -->
      <div *ngIf="activeScenario" class="argus-panel p-4 space-y-4">
        <div class="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div class="space-y-1 min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <span class="text-sm font-semibold text-ink-primary">{{ activeScenario.name }}</span>
              <span class="font-mono text-[11px] px-1.5 py-0.5 rounded bg-surface-secondary border border-line text-ink-secondary">
                Target: {{ activeScenario.targetHostname }}
              </span>
            </div>
            <p class="text-xs text-ink-secondary">{{ activeScenario.description }}</p>
            <div class="text-[11px] font-mono text-ink-secondary flex flex-wrap items-center gap-x-2">
              <span>MITRE: <strong class="text-accent-text">{{ activeScenario.mitreTechnique }}</strong></span>
              <span>&middot;</span>
              <span>Expected Sigma Rules: <strong class="text-ink-primary">{{ activeScenario.expectedSigmaRules.join(', ') }}</strong></span>
            </div>
          </div>

          <div class="flex flex-wrap items-center gap-2 shrink-0">
            <button
              *ngIf="!state.isSimulating() || state.isSimulationPaused()"
              type="button"
              (click)="startOrResume()"
              class="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors">
              <app-icon name="play" [size]="13"></app-icon>
              <span>{{ state.isSimulationPaused() ? 'Resume' : 'Start Replay' }}</span>
            </button>

            <button
              *ngIf="state.isSimulating() && !state.isSimulationPaused()"
              type="button"
              (click)="state.pauseSimulation()"
              class="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md border text-xs font-medium transition-colors"
              style="color: var(--sev-medium-text); background-color: var(--sev-medium-bg); border-color: var(--sev-medium-border);">
              <app-icon name="pause" [size]="13"></app-icon>
              <span>Pause</span>
            </button>

            <button
              type="button"
              (click)="state.stepSimulation()"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-surface hover:bg-surface-hover border border-line text-ink-primary text-xs font-medium transition-colors">
              <app-icon name="fast-forward" [size]="13" classNames="text-ink-secondary"></app-icon>
              <span>Step (+1)</span>
            </button>

            <select
              [ngModel]="state.simulationSpeed()"
              (ngModelChange)="state.setSimulationSpeed($event)"
              aria-label="Simulation playback speed"
              class="argus-input px-2.5 py-1.5 text-xs cursor-pointer">
              <option value="Slow">Speed: Slow (3.5s)</option>
              <option value="Normal">Speed: Normal (1.8s)</option>
              <option value="Fast">Speed: Fast (0.8s)</option>
            </select>

            <button
              type="button"
              (click)="state.resetSimulation()"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border text-xs font-medium transition-colors"
              style="color: var(--sev-critical-text); background-color: var(--sev-critical-bg); border-color: var(--sev-critical-border);">
              <app-icon name="rotate-ccw" [size]="13"></app-icon>
              <span>Reset</span>
            </button>
          </div>
        </div>

        <!-- Step Progress -->
        <div>
          <div class="flex items-center justify-between text-[11px] font-mono text-ink-secondary mb-1.5">
            <span>Execution Progress</span>
            <span class="tabular-nums">
              Step {{ state.currentStepIndex() }} / {{ activeScenario.steps.length }}
              ({{ Math.round((state.currentStepIndex() / activeScenario.steps.length) * 100) }}%)
            </span>
          </div>
          <div class="w-full h-1.5 rounded-full bg-surface-secondary overflow-hidden">
            <div
              class="h-full bg-accent rounded-full transition-all duration-300"
              [style.width.%]="(state.currentStepIndex() / activeScenario.steps.length) * 100">
            </div>
          </div>
        </div>
      </div>

      <!-- Live Telemetry & Detection Synchronization Split -->
      <div class="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <!-- Left: Live Simulated Event Stream (7 cols) -->
        <section class="lg:col-span-7 argus-panel overflow-hidden flex flex-col">
          <div class="px-4 py-3 border-b border-line bg-surface-secondary flex items-center justify-between">
            <div class="flex items-center gap-2">
              <span
                *ngIf="state.isSimulating() && !state.isSimulationPaused()"
                class="w-2 h-2 rounded-full animate-pulse"
                style="background-color: var(--sev-healthy-dot);">
              </span>
              <h2 class="text-xs font-semibold text-ink-primary">Live Telemetry Stream</h2>
            </div>
            <span class="font-mono text-[11px] text-ink-secondary tabular-nums">
              {{ state.liveSimulatedEvents().length }} events ingested
            </span>
          </div>

          <div class="p-4 space-y-2.5 max-h-[460px] overflow-y-auto">
            <div
              *ngFor="let evt of state.liveSimulatedEvents()"
              class="p-3 rounded border border-line bg-surface-secondary space-y-1.5 animate-argus-slide-up">
              <div class="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <div class="flex items-center gap-2">
                  <span class="font-mono text-ink-secondary">{{ evt.timestamp }}</span>
                  <span class="px-1.5 py-0.2 rounded bg-surface border border-line text-ink-secondary">{{ evt.category }}</span>
                </div>
                <app-severity-badge [severity]="evt.severity"></app-severity-badge>
              </div>
              <div class="font-mono text-xs font-semibold text-ink-primary">
                {{ evt.processName }} <span class="text-ink-secondary font-normal">(PID {{ evt.processId }})</span>
              </div>
              <div class="font-mono text-[11px] text-ink-secondary bg-surface-inset p-2 rounded border border-line-subtle break-all select-all">
                {{ evt.commandLine }}
              </div>
              <div *ngIf="evt.associatedRuleName" class="flex items-center justify-between text-[11px] pt-1 border-t border-line-subtle">
                <span class="text-ink-secondary">Matched Rule: <strong class="text-ink-primary">{{ evt.associatedRuleName }}</strong></span>
                <span class="font-mono font-semibold text-accent-text">{{ evt.associatedRuleId }}</span>
              </div>
            </div>

            <app-empty-state
              *ngIf="state.liveSimulatedEvents().length === 0"
              icon="play"
              title="Ready for telemetry replay"
              description="Click Start Replay or Step (+1) above to ingest Windows Sysmon telemetry into the detection pipeline.">
            </app-empty-state>
          </div>
        </section>

        <!-- Right: Detection & Correlation Monitor (5 cols) -->
        <section class="lg:col-span-5 space-y-4">
          <!-- Correlated Incident Banner -->
          <div
            *ngIf="state.simulatedIncidentCreated() as simInc"
            class="argus-panel p-4 space-y-3 border-[color:var(--sev-critical-border)] animate-argus-slide-up">
            <div class="flex items-center justify-between">
              <app-severity-badge severity="Critical"></app-severity-badge>
              <span class="font-mono text-xs font-semibold" style="color: var(--sev-critical-text);">
                Risk {{ simInc.riskScore }}/100
              </span>
            </div>
            <div>
              <div class="font-mono text-[11px] text-accent-text font-semibold">{{ simInc.incidentNumber }}</div>
              <h3 class="text-sm font-semibold text-ink-primary mt-0.5">{{ simInc.title }}</h3>
              <p class="text-xs text-ink-secondary mt-1 line-clamp-2">{{ simInc.description }}</p>
            </div>
            <div class="p-2.5 rounded bg-surface-secondary border border-line text-[11px] font-mono text-ink-secondary space-y-0.5">
              <div>Correlated Events: <strong class="text-ink-primary">{{ simInc.correlatedEventIds.length }}</strong></div>
              <div>Sigma Signatures: <strong class="text-accent-text">{{ simInc.correlatedRuleIds.join(', ') }}</strong></div>
            </div>
            <a
              [routerLink]="['/investigations', simInc.id]"
              class="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors">
              <span>Inspect in Investigation Workspace</span>
              <app-icon name="chevron-right" [size]="13"></app-icon>
            </a>
          </div>

          <!-- Persisted Incidents Created in Session -->
          <div
            *ngIf="state.createdReplayIncidents().length > 0"
            class="argus-panel p-4 space-y-2.5 border-[color:var(--sev-critical-border)]">
            <div class="flex items-center justify-between">
              <h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">Persisted Incidents ({{ state.createdReplayIncidents().length }})</h3>
              <a routerLink="/incidents" class="text-[11px] font-medium text-accent-text hover:underline">All Incidents &rarr;</a>
            </div>
            <div class="space-y-2">
              <div
                *ngFor="let inc of state.createdReplayIncidents()"
                class="p-2.5 rounded bg-surface-secondary border border-line flex items-center justify-between gap-2 text-xs">
                <div class="min-w-0">
                  <div class="font-mono text-[11px] font-semibold text-accent-text">{{ inc.incidentNumber }} &middot; {{ inc.hostname }}</div>
                  <div class="text-ink-primary font-medium truncate">{{ inc.title }}</div>
                </div>
                <a
                  [routerLink]="['/investigations', inc.id]"
                  class="px-2.5 py-1 rounded bg-accent hover:bg-accent-hover text-white text-[11px] font-medium shrink-0">
                  Inspect
                </a>
              </div>
            </div>
          </div>

          <!-- Engine Interception State -->
          <div class="argus-panel p-4 space-y-2.5">
            <h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">Detection Engine State</h3>
            <dl class="divide-y divide-line-subtle text-xs">
              <div class="py-2 flex justify-between">
                <dt class="text-ink-secondary">Target Endpoint</dt>
                <dd class="font-mono font-semibold text-ink-primary">{{ activeScenario?.targetHostname }}</dd>
              </div>
              <div class="py-2 flex justify-between">
                <dt class="text-ink-secondary">Endpoint Risk Score</dt>
                <dd class="font-mono font-semibold" style="color: var(--sev-critical-text);">{{ getTargetEndpointRisk() }}/100</dd>
              </div>
              <div class="py-2 flex justify-between">
                <dt class="text-ink-secondary">Correlated Incident</dt>
                <dd class="font-mono text-ink-primary">
                  {{ state.simulatedIncidentCreated() ? state.simulatedIncidentCreated()?.incidentNumber : 'Pending threshold' }}
                </dd>
              </div>
              <div class="py-2 flex justify-between">
                <dt class="text-ink-secondary">Host Evidence</dt>
                <dd class="font-mono font-semibold" style="color: var(--sev-healthy-text);">{{ getSimulatedEvidenceCount() }} items</dd>
              </div>
            </dl>
          </div>

          <!-- Generated Evidence Preview -->
          <div class="argus-panel p-4 space-y-2.5">
            <div class="flex items-center justify-between">
              <h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">Captured Artifacts</h3>
              <a routerLink="/evidence" class="text-[11px] font-medium text-accent-text hover:underline">Evidence Vault &rarr;</a>
            </div>
            <div class="space-y-2">
              <div
                *ngFor="let ev of getSimulatedEvidence()"
                class="p-2.5 rounded bg-surface-secondary border border-line text-[11px] font-mono">
                <div class="flex items-center justify-between text-ink-primary font-semibold">
                  <span>{{ ev.fileName }}</span>
                  <span class="text-ink-secondary">{{ ev.fileSize }}</span>
                </div>
                <div class="text-ink-secondary truncate text-[10.5px] mt-0.5">{{ ev.filePath }}</div>
                <div class="text-accent-text truncate text-[10.5px] mt-0.5">SHA-512: {{ ev.sha512Hash.substring(0, 24) }}...</div>
              </div>
              <div *ngIf="getSimulatedEvidence().length === 0" class="text-xs text-ink-secondary py-2 text-center">
                No artifacts archived for this host yet.
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>
  `
})
export class SimulationLabComponent {
  state = inject(SecurityStateService);
  Math = Math;

  get activeScenario(): SimulationScenario | undefined {
    return this.state.getActiveScenario();
  }

  selectScenario(id: string): void {
    this.state.selectScenario(id);
  }

  startOrResume(): void {
    if (this.state.isSimulationPaused()) {
      this.state.resumeSimulation();
    } else {
      this.state.startSimulation();
    }
  }

  getTargetEndpointRisk(): number {
    const sc = this.activeScenario;
    if (!sc) return 0;
    const ep = this.state.getEndpointById(sc.targetEndpointId);
    return ep ? ep.riskScore : 0;
  }

  getSimulatedEvidenceCount(): number {
    const epId = this.activeScenario?.targetEndpointId;
    return this.state.evidence().filter(e => !epId || e.endpointId === epId).length;
  }

  getSimulatedEvidence() {
    const epId = this.activeScenario?.targetEndpointId;
    return this.state.evidence().filter(e => !epId || e.endpointId === epId).slice(0, 3);
  }
}
