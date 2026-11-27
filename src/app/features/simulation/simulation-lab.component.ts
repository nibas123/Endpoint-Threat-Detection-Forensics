import { Component, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule, Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { SimulationScenario, SimulationStep } from '../../core/models/security.models';

@Component({
  selector: 'app-simulation-lab',
  standalone: true,
  imports: [CommonModule, RouterModule, FormsModule, IconComponent],
  template: `
    <div class="space-y-6">
      <!-- Special Simulation Lab Header -->
      <div class="p-6 rounded-2xl bg-gradient-to-r from-[#0d172e] via-[#101c38] to-[#0a1020] border border-sky-500/30 shadow-xl relative overflow-hidden">
        <div class="absolute -right-10 -bottom-10 w-64 h-64 bg-sky-500/5 rounded-full blur-3xl pointer-events-none"></div>

        <div class="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div class="flex items-center gap-2.5">
              <span class="px-2.5 py-0.5 rounded-full bg-purple-500/20 text-purple-300 border border-purple-500/40 text-[10px] font-mono font-bold tracking-wider uppercase">
                Isolated Testing Environment
              </span>
              <span class="text-xs text-slate-400 font-mono">/sim</span>
            </div>
            <h1 class="text-2xl font-extrabold text-slate-100 tracking-tight mt-1.5 flex items-center gap-2.5">
              <app-icon name="flask-conical" [size]="26" classNames="text-sky-400"></app-icon>
              Endpoint Attack Simulation Lab
            </h1>
            <p class="text-xs text-slate-300 mt-1 max-w-2xl leading-relaxed">
              Execute controlled simulated multi-stage attack scenarios. Observe real-time Sigma rule evaluation, 
              automated Sysmon event correlation, dynamic timeline reconstruction, and forensic evidence generation synchronized across the ARGUS dashboard.
            </p>
          </div>

          <div class="flex items-center gap-3">
            <a 
              routerLink="/" 
              class="px-3.5 py-2 rounded-xl bg-slate-800/80 hover:bg-slate-700 text-slate-200 text-xs font-semibold flex items-center gap-2 border border-slate-700 transition-colors">
              <app-icon name="layout-grid" [size]="14"></app-icon>
              <span>Back to SOC Dashboard</span>
            </a>
          </div>
        </div>
      </div>

      <!-- A. Scenario Selection Cards (5 Scenarios) -->
      <div>
        <div class="flex items-center justify-between mb-3">
          <h2 class="text-xs font-semibold text-slate-300 uppercase tracking-wider flex items-center gap-2">
            <app-icon name="layers" [size]="14" classNames="text-sky-400"></app-icon>
            Select Attack Scenario
          </h2>
          <span class="text-[11px] text-slate-400">5 Pre-Configured Telemetry Sequences</span>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-5 gap-3">
          <div 
            *ngFor="let sc of state.scenarios()" 
            (click)="selectScenario(sc.id)"
            [class]="state.activeScenarioId() === sc.id ? 'ring-2 ring-sky-500 border-sky-500 bg-[#111e38]' : 'bg-[#0c1322] border-[#1b263b] hover:border-slate-700'"
            class="p-4 rounded-xl border transition-all cursor-pointer flex flex-col justify-between group shadow-sm">
            <div>
              <div class="flex items-center justify-between text-[11px] mb-2 font-mono">
                <span class="font-bold text-sky-400">{{ sc.id }}</span>
                <span 
                  class="px-1.5 py-0.2 rounded font-sans text-[10px]"
                  [ngClass]="sc.expectedSeverity === 'Critical' ? 'bg-red-500/20 text-red-300' : 'bg-amber-500/20 text-amber-300'">
                  {{ sc.expectedSeverity }}
                </span>
              </div>
              <h3 class="text-xs font-bold text-slate-100 group-hover:text-sky-300 line-clamp-2 leading-tight">
                {{ sc.name }}
              </h3>
              <p class="text-[11px] text-slate-400 mt-1 line-clamp-2">{{ sc.description }}</p>
            </div>

            <div class="mt-3 pt-2.5 border-t border-slate-800/80 text-[10px] text-slate-400 font-mono">
              <div>Target: <span class="text-slate-200">{{ sc.targetHostname }}</span></div>
              <div class="text-sky-400 truncate mt-0.5">{{ sc.mitreTechnique }}</div>
            </div>
          </div>
        </div>
      </div>

      <!-- Active Scenario Details & Controls Bar -->
      <div *ngIf="activeScenario" class="p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm space-y-4">
        <div class="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <div class="flex items-center gap-2">
              <span class="text-xs font-mono font-bold text-sky-400 bg-sky-950 px-2 py-0.5 rounded border border-sky-800/60">
                ACTIVE SCENARIO
              </span>
              <h2 class="text-base font-bold text-slate-100">{{ activeScenario.name }}</h2>
            </div>
            <p class="text-xs text-slate-300 mt-1">{{ activeScenario.description }}</p>
            <div class="flex flex-wrap items-center gap-3 mt-2 text-[11px] font-mono text-slate-400">
              <span>Target: <strong class="text-slate-200">{{ activeScenario.targetHostname }}</strong></span>
              <span>&bull;</span>
              <span>Technique: <strong class="text-sky-300">{{ activeScenario.mitreTechnique }}</strong></span>
              <span>&bull;</span>
              <span>Expected Rules: <strong class="text-amber-300">{{ activeScenario.expectedSigmaRules.join(', ') }}</strong></span>
            </div>
          </div>

          <!-- B. Interactive Simulation Controls -->
          <div class="flex flex-wrap items-center gap-2">
            <!-- Start / Resume Button -->
            <button 
              *ngIf="!state.isSimulating() || state.isSimulationPaused()"
              (click)="startOrResume()"
              class="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold flex items-center gap-2 shadow-lg shadow-emerald-900/40 transition-colors">
              <app-icon name="play" [size]="14"></app-icon>
              <span>{{ state.isSimulationPaused() ? 'Resume Simulation' : 'Start Simulation' }}</span>
            </button>

            <!-- Pause Button -->
            <button 
              *ngIf="state.isSimulating() && !state.isSimulationPaused()"
              (click)="state.pauseSimulation()"
              class="px-4 py-2 rounded-xl bg-amber-600 hover:bg-amber-500 text-white text-xs font-bold flex items-center gap-2 shadow-lg shadow-amber-900/40 transition-colors">
              <app-icon name="pause" [size]="14"></app-icon>
              <span>Pause</span>
            </button>

            <!-- Step Through Button -->
            <button 
              (click)="state.stepSimulation()"
              class="px-3.5 py-2 rounded-xl bg-[#070b14] hover:bg-slate-800 border border-[#1e2d47] text-slate-200 text-xs font-semibold flex items-center gap-1.5 transition-colors">
              <app-icon name="fast-forward" [size]="14"></app-icon>
              <span>Step (+1 Event)</span>
            </button>

            <!-- Reset Button -->
            <button 
              (click)="state.resetSimulation()"
              class="px-3.5 py-2 rounded-xl bg-[#070b14] hover:bg-red-950/40 border border-red-500/30 text-red-300 text-xs font-semibold flex items-center gap-1.5 transition-colors">
              <app-icon name="rotate-ccw" [size]="14"></app-icon>
              <span>Reset State</span>
            </button>

            <!-- Speed Control -->
            <div class="flex items-center gap-1 bg-[#070b14] px-2.5 py-1.5 rounded-xl border border-[#1e2d47] text-xs">
              <span class="text-slate-400">Speed:</span>
              <select 
                [ngModel]="state.simulationSpeed()" 
                (ngModelChange)="state.setSimulationSpeed($event)"
                class="bg-transparent text-slate-200 focus:outline-none cursor-pointer font-semibold">
                <option value="Slow">Slow (3.5s)</option>
                <option value="Normal">Normal (1.8s)</option>
                <option value="Fast">Fast (0.8s)</option>
              </select>
            </div>
          </div>
        </div>

        <!-- Attack Sequence Progress Bar -->
        <div>
          <div class="flex items-center justify-between text-xs font-mono mb-1.5">
            <span class="text-slate-400">Execution Progression</span>
            <span class="text-sky-400 font-bold">
              Step {{ state.currentStepIndex() }} of {{ activeScenario.steps.length }}
              ({{ Math.round((state.currentStepIndex() / activeScenario.steps.length) * 100) }}%)
            </span>
          </div>
          <div class="w-full bg-[#070b14] h-2 rounded-full overflow-hidden border border-slate-800">
            <div 
              class="h-full bg-gradient-to-r from-sky-500 to-indigo-500 transition-all duration-300 rounded-full"
              [style.width.%]="(state.currentStepIndex() / activeScenario.steps.length) * 100">
            </div>
          </div>
        </div>
      </div>

      <!-- Live Simulation Execution View (Two Column Split) -->
      <div class="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <!-- Left: Progressive Event Stream (7 cols) -->
        <div class="lg:col-span-7 p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm flex flex-col justify-between">
          <div>
            <div class="flex items-center justify-between mb-3">
              <div class="flex items-center gap-2">
                <app-icon name="terminal" [size]="16" classNames="text-sky-400"></app-icon>
                <h3 class="text-sm font-semibold text-slate-100">Live Telemetry Event Stream</h3>
                <span *ngIf="state.isSimulating() && !state.isSimulationPaused()" class="flex h-2 w-2 relative">
                  <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                  <span class="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
                </span>
              </div>
              <span class="text-[11px] font-mono text-slate-400">{{ state.liveSimulatedEvents().length }} Events Emitted</span>
            </div>

            <!-- Events Flow List -->
            <div class="space-y-2.5 max-h-96 overflow-y-auto pr-1">
              <div 
                *ngFor="let evt of state.liveSimulatedEvents()"
                class="p-3 rounded-lg bg-[#070b14] border border-[#1a2538] text-xs font-mono transition-all animate-slide-in">
                <div class="flex items-center justify-between mb-1 text-[11px]">
                  <span class="text-slate-400">{{ evt.timestamp }}</span>
                  <span class="text-sky-400 font-bold font-sans">{{ evt.category }}</span>
                  <span 
                    class="px-1.5 py-0.2 rounded font-sans text-[10px] font-semibold"
                    [ngClass]="evt.severity === 'Critical' ? 'bg-red-500/20 text-red-300' : (evt.severity === 'High' ? 'bg-orange-500/20 text-orange-300' : 'bg-slate-800 text-slate-300')">
                    {{ evt.severity }}
                  </span>
                </div>
                <div class="text-slate-200 text-xs font-bold break-all">{{ evt.processName }} (PID: {{ evt.processId }})</div>
                <div class="text-sky-200/90 text-[11px] break-all bg-black/40 p-1.5 rounded border border-slate-900 mt-1 select-all">
                  {{ evt.commandLine }}
                </div>
                <div *ngIf="evt.associatedRuleName" class="mt-1.5 flex items-center justify-between text-[10px] text-amber-300 font-sans border-t border-slate-800/80 pt-1">
                  <span>Matched Rule: <strong>{{ evt.associatedRuleName }}</strong></span>
                  <span class="font-mono text-sky-400 font-bold">{{ evt.associatedRuleId }}</span>
                </div>
              </div>

              <!-- Empty state before simulation begins -->
              <div *ngIf="state.liveSimulatedEvents().length === 0" class="p-12 text-center text-slate-400 text-xs font-sans">
                <app-icon name="play" [size]="28" classNames="mx-auto mb-2 text-slate-400"></app-icon>
                <p>Click <strong>Start Simulation</strong> or <strong>Step</strong> to generate live Windows attack telemetry.</p>
              </div>
            </div>
          </div>
        </div>

        <!-- Right: Detection & Correlation Engine Monitor (5 cols) -->
        <div class="lg:col-span-5 space-y-4">
          <!-- Incident Correlation Box (Appears when correlated) -->
          <div 
            *ngIf="state.simulatedIncidentCreated()" 
            class="p-5 rounded-xl bg-gradient-to-br from-red-950/40 via-[#0e1626] to-[#070b14] border-2 border-red-500/60 shadow-xl animate-fade-in space-y-3">
            <div class="flex items-center justify-between">
              <span class="text-[10px] font-bold font-mono tracking-wider uppercase px-2 py-0.5 rounded bg-red-500/30 text-red-300 border border-red-500/50">
                THREAT CORRELATED
              </span>
              <span class="font-mono text-xs font-bold text-red-400">
                Risk Score: {{ state.simulatedIncidentCreated()?.riskScore }}/100
              </span>
            </div>

            <div>
              <h3 class="text-sm font-bold text-slate-100">{{ state.simulatedIncidentCreated()?.title }}</h3>
              <p class="text-xs text-slate-300 mt-1 line-clamp-2">{{ state.simulatedIncidentCreated()?.description }}</p>
            </div>

            <div class="p-2.5 rounded bg-[#070b14] border border-slate-800 text-[11px] font-mono text-slate-400">
              <div>Correlated Events: <span class="text-sky-300">{{ state.simulatedIncidentCreated()?.correlatedEventIds?.length }} events</span></div>
              <div>Sigma Signatures: <span class="text-amber-300">{{ state.simulatedIncidentCreated()?.correlatedRuleIds?.join(', ') }}</span></div>
            </div>

            <div class="pt-1 flex justify-end">
              <a 
                [routerLink]="['/investigations', state.simulatedIncidentCreated()?.id]"
                class="px-3.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-bold flex items-center gap-1.5 transition-colors shadow-md">
                <span>Open in Forensic Workspace</span>
                <app-icon name="chevron-right" [size]="14"></app-icon>
              </a>
            </div>
          </div>

          <!-- Detection Engine Real-time Status -->
          <div class="p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm space-y-3">
            <h3 class="text-xs font-semibold text-slate-300 uppercase tracking-wider flex items-center gap-2">
              <app-icon name="shield-check" [size]="15" classNames="text-emerald-400"></app-icon>
              Detection Engine Interception
            </h3>
            <div class="space-y-2 text-xs">
              <div class="flex justify-between py-1.5 border-b border-slate-800">
                <span class="text-slate-400">Target Endpoint</span>
                <span class="text-slate-200 font-mono font-bold">{{ activeScenario?.targetHostname }}</span>
              </div>
              <div class="flex justify-between py-1.5 border-b border-slate-800">
                <span class="text-slate-400">Target Endpoint Risk</span>
                <span class="text-red-400 font-mono font-bold">
                  {{ getTargetEndpointRisk() }}/100
                </span>
              </div>
              <div class="flex justify-between py-1.5 border-b border-slate-800">
                <span class="text-slate-400">Correlated Threat Incident</span>
                <span class="text-slate-200 font-mono">
                  {{ state.simulatedIncidentCreated() ? state.simulatedIncidentCreated()?.incidentNumber : 'Evaluating Threshold...' }}
                </span>
              </div>
              <div class="flex justify-between py-1.5">
                <span class="text-slate-400">Evidence Generated</span>
                <span class="text-emerald-400 font-mono font-bold">
                  {{ getSimulatedEvidenceCount() }} Artifacts Captured
                </span>
              </div>
            </div>
          </div>

          <!-- Forensic Evidence Preview -->
          <div class="p-5 rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm space-y-3">
            <div class="flex items-center justify-between">
              <h3 class="text-xs font-semibold text-slate-300 uppercase tracking-wider flex items-center gap-2">
                <app-icon name="database" [size]="15" classNames="text-sky-400"></app-icon>
                Simulated Evidence Capture
              </h3>
              <a routerLink="/evidence" class="text-[11px] text-sky-400 hover:underline">Vault &rarr;</a>
            </div>

            <div class="space-y-2">
              <div 
                *ngFor="let ev of getSimulatedEvidence()"
                class="p-2.5 rounded-lg bg-[#070b14] border border-slate-800 text-[11px] font-mono">
                <div class="flex items-center justify-between text-sky-400 font-bold">
                  <span>{{ ev.fileName }}</span>
                  <span class="text-emerald-400 text-[10px]">{{ ev.fileSize }}</span>
                </div>
                <div class="text-slate-400 truncate text-[10px] mt-0.5">{{ ev.filePath }}</div>
                <div class="text-slate-400 text-[10px] truncate mt-0.5">SHA-256: {{ ev.sha256Hash.substring(0, 24) }}...</div>
              </div>

              <div *ngIf="getSimulatedEvidence().length === 0" class="text-center py-4 text-slate-400 text-xs">
                No artifacts collected yet. Step through attack sequence to generate evidence.
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  `
})
export class SimulationLabComponent {
  state = inject(SecurityStateService);
  router = inject(Router);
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
    return this.state.evidence().filter(e => e.isSimulatedDemoValue).length;
  }

  getSimulatedEvidence() {
    return this.state.evidence().filter(e => e.isSimulatedDemoValue).slice(0, 3);
  }
}


