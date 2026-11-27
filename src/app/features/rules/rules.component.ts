import { Component, inject, computed, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, RouterModule } from '@angular/router';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { SigmaRule } from '../../core/models/security.models';

@Component({
  selector: 'app-rules',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule, IconComponent],
  template: `
    <div class="space-y-6">
      <!-- Page Header -->
      <div class="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#1a2538] pb-4">
        <div>
          <div class="flex items-center gap-2">
            <h1 class="text-xl font-bold text-slate-100 tracking-tight flex items-center gap-2.5">
              <app-icon name="file-code" [size]="22" classNames="text-sky-400"></app-icon>
              Sigma Threat Detection Rules
            </h1>
            <span class="px-2 py-0.5 rounded bg-sky-950/80 text-sky-300 border border-sky-800/60 text-[10px] font-mono font-semibold">
              SIGMA v2.0 SPEC
            </span>
          </div>
          <p class="text-xs text-slate-400 mt-1">
            Open-source generic signature format for Windows Sysmon event correlation and detection logic.
          </p>
        </div>

        <!-- Simulation Notice Badge -->
        <div class="px-3 py-1.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 text-xs flex items-center gap-2">
          <app-icon name="alert-circle" [size]="14"></app-icon>
          <span>Demonstration rule matches evaluated against simulated Windows telemetry</span>
        </div>
      </div>

      <!-- Quick Metrics Bar -->
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Total Sigma Rules</span>
            <div class="text-xl font-bold font-mono text-slate-100 mt-0.5">{{ totalRules() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-slate-800 text-slate-300">
            <app-icon name="file-code" [size]="16"></app-icon>
          </div>
        </div>

        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Active Rules</span>
            <div class="text-xl font-bold font-mono text-emerald-400 mt-0.5">{{ activeRules() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-emerald-950/60 text-emerald-400 border border-emerald-800/40">
            <app-icon name="shield-check" [size]="16"></app-icon>
          </div>
        </div>

        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Disabled / Testing</span>
            <div class="text-xl font-bold font-mono text-slate-400 mt-0.5">{{ disabledRules() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-slate-800 text-slate-400">
            <app-icon name="pause" [size]="16"></app-icon>
          </div>
        </div>

        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Total Triggers Today</span>
            <div class="text-xl font-bold font-mono text-sky-400 mt-0.5">{{ totalTriggers() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-sky-950/60 text-sky-400 border border-sky-800/40">
            <app-icon name="activity" [size]="16"></app-icon>
          </div>
        </div>
      </div>

      <!-- Filters & Search -->
      <div class="p-4 rounded-xl bg-[#0c1322] border border-[#1b263b] flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        <div class="relative flex-1 max-w-sm">
          <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
            <app-icon name="search" [size]="14"></app-icon>
          </div>
          <input 
            type="text" 
            [(ngModel)]="searchQuery" 
            placeholder="Search rule title, ID, MITRE technique, or tactic..."
            class="w-full pl-9 pr-3 py-1.5 bg-[#070b14] border border-[#1e2d47] focus:border-sky-500 rounded-lg text-xs text-slate-200 placeholder-slate-400 focus:outline-none">
        </div>

        <div class="flex flex-wrap items-center gap-2.5 text-xs">
          <!-- Severity Filter -->
          <div class="flex items-center gap-1.5 bg-[#070b14] px-2.5 py-1 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400">Severity:</span>
            <select 
              [(ngModel)]="severityFilter"
              class="bg-transparent text-slate-200 focus:outline-none cursor-pointer">
              <option value="ALL">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>

          <!-- Status Filter -->
          <div class="flex items-center gap-1.5 bg-[#070b14] px-2.5 py-1 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400">Status:</span>
            <select 
              [(ngModel)]="statusFilter"
              class="bg-transparent text-slate-200 focus:outline-none cursor-pointer">
              <option value="ALL">All Statuses</option>
              <option value="Active">Active</option>
              <option value="Disabled">Disabled</option>
            </select>
          </div>
        </div>
      </div>

      <!-- Rules Table -->
      <div class="rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm overflow-hidden">
        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs">
            <thead>
              <tr class="bg-[#080d17] border-b border-slate-800 text-slate-400 text-[11px] font-semibold tracking-wider">
                <th class="py-3 px-4">Rule Name</th>
                <th class="py-3 px-4">Rule ID</th>
                <th class="py-3 px-4">Severity</th>
                <th class="py-3 px-4">MITRE ATT&amp;CK Technique</th>
                <th class="py-3 px-4">Log Source</th>
                <th class="py-3 px-4 text-center">Status</th>
                <th class="py-3 px-4 text-center">Trigger Count</th>
                <th class="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-800/60 font-sans">
              <tr 
                *ngFor="let rule of filteredRules()" 
                (click)="selectRule(rule)"
                class="hover:bg-slate-800/40 transition-colors cursor-pointer group">
                <td class="py-3 px-4 font-semibold text-slate-100 group-hover:text-sky-300">
                  {{ rule.title }}
                </td>
                <td class="py-3 px-4 font-mono text-sky-400 font-bold text-[11px]">{{ rule.ruleId }}</td>
                <td class="py-3 px-4 font-mono">
                  <span 
                    class="px-2 py-0.5 rounded text-[10px] font-semibold"
                    [ngClass]="{
                      'bg-red-500/20 text-red-300 border border-red-500/30': rule.severity === 'Critical',
                      'bg-orange-500/20 text-orange-300 border border-orange-500/30': rule.severity === 'High',
                      'bg-amber-500/20 text-amber-300 border border-amber-500/30': rule.severity === 'Medium',
                      'bg-sky-500/20 text-sky-300 border border-sky-500/30': rule.severity === 'Low'
                    }">
                    {{ rule.severity }}
                  </span>
                </td>
                <td class="py-3 px-4">
                  <span class="font-mono text-sky-300 font-semibold text-[11px]">{{ rule.mitreTechniqueId }}</span>
                  <span class="text-slate-400 text-[11px] ml-1">({{ rule.mitreTactic }})</span>
                </td>
                <td class="py-3 px-4 font-mono text-slate-400 text-[11px] truncate max-w-xs">{{ rule.logSource }}</td>
                <td class="py-3 px-4 text-center font-mono">
                  <span 
                    class="px-2 py-0.5 rounded text-[10px] font-semibold"
                    [ngClass]="rule.status === 'Active' ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' : 'bg-slate-800 text-slate-400'">
                    {{ rule.status }}
                  </span>
                </td>
                <td class="py-3 px-4 text-center font-mono font-bold text-slate-200">
                  {{ rule.triggerCount }}
                </td>
                <td class="py-3 px-4 text-right">
                  <button 
                    (click)="$event.stopPropagation(); state.toggleRuleStatus(rule.id)"
                    class="px-2 py-1 rounded bg-[#070b14] hover:bg-slate-800 text-slate-300 text-[11px] border border-slate-800 transition-colors">
                    {{ rule.status === 'Active' ? 'Disable' : 'Enable' }}
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Rule Detail Modal with Syntax-Highlighted Sigma YAML -->
      <div 
        *ngIf="selectedRule" 
        class="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
        <div class="bg-[#0e1626] border border-[#253755] rounded-xl max-w-3xl w-full shadow-2xl overflow-hidden max-h-[90vh] flex flex-col">
          <!-- Modal Header -->
          <div class="p-4 border-b border-slate-800 flex items-center justify-between bg-[#090d16]">
            <div class="flex items-center gap-3">
              <span class="font-mono font-bold text-sky-400 text-sm">{{ selectedRule.ruleId }}</span>
              <h3 class="text-sm font-semibold text-slate-100">{{ selectedRule.title }}</h3>
            </div>
            <button (click)="selectedRule = null" class="text-slate-400 hover:text-slate-100">
              <app-icon name="x" [size]="16"></app-icon>
            </button>
          </div>

          <!-- Modal Body -->
          <div class="p-5 overflow-y-auto space-y-4 text-xs font-sans">
            <!-- Metadata Grid -->
            <div class="grid grid-cols-3 gap-3 p-3 rounded-lg bg-[#070b14] border border-slate-800 font-mono text-[11px]">
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">Severity Tier</span>
                <span class="text-red-400 font-bold">{{ selectedRule.severity }}</span>
              </div>
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">MITRE ATT&amp;CK</span>
                <span class="text-sky-300 font-semibold">{{ selectedRule.mitreTechniqueId }} ({{ selectedRule.mitreTactic }})</span>
              </div>
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">Trigger Frequency</span>
                <span class="text-emerald-400 font-bold">{{ selectedRule.triggerCount }} matches today</span>
              </div>
            </div>

            <!-- Description -->
            <div>
              <label class="block text-slate-400 font-semibold mb-1">Threat Description</label>
              <p class="text-slate-300 leading-relaxed">{{ selectedRule.description }}</p>
            </div>

            <!-- Sigma Detection Logic Summary -->
            <div>
              <label class="block text-slate-400 font-semibold mb-1">Sysmon Condition Logic</label>
              <div class="p-3 rounded-lg bg-black/40 border border-slate-800 font-mono text-xs text-slate-300 whitespace-pre leading-relaxed">
{{ selectedRule.detectionLogic }}
              </div>
            </div>

            <!-- Syntax-Highlighted Sigma YAML Viewer -->
            <div>
              <div class="flex items-center justify-between mb-1">
                <label class="text-slate-400 font-semibold flex items-center gap-1.5">
                  <app-icon name="file-code" [size]="13" classNames="text-sky-400"></app-icon>
                  <span>Sigma Rule Specification (YAML)</span>
                </label>
                <button 
                  (click)="copyYaml(selectedRule.sigmaYaml)"
                  class="text-[11px] text-sky-400 hover:text-sky-300 flex items-center gap-1">
                  <app-icon name="copy" [size]="12"></app-icon>
                  <span>Copy YAML</span>
                </button>
              </div>

              <!-- Styled YAML Container -->
              <div class="p-3.5 rounded-lg bg-[#060a14] border border-sky-500/30 font-mono text-xs text-emerald-300 whitespace-pre overflow-x-auto leading-relaxed shadow-inner">
{{ selectedRule.sigmaYaml }}
              </div>
            </div>
          </div>

          <!-- Modal Footer -->
          <div class="p-3 bg-[#090d16] border-t border-slate-800 flex justify-between items-center">
            <span class="text-slate-400 text-[11px]">Author: {{ selectedRule.author }}</span>
            <button 
              (click)="selectedRule = null"
              class="px-4 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium">
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  `
})
export class RulesComponent implements OnInit {
  state = inject(SecurityStateService);
  route = inject(ActivatedRoute);

  searchQuery = '';
  severityFilter = 'ALL';
  statusFilter = 'ALL';
  selectedRule: SigmaRule | null = null;

  totalRules = computed(() => this.state.rules().length);
  activeRules = computed(() => this.state.rules().filter(r => r.status === 'Active').length);
  disabledRules = computed(() => this.state.rules().filter(r => r.status !== 'Active').length);
  totalTriggers = computed(() => this.state.rules().reduce((acc, r) => acc + r.triggerCount, 0));

  filteredRules = computed(() => {
    let list = this.state.rules();
    const q = this.searchQuery.toLowerCase().trim();

    if (q) {
      list = list.filter(r => 
        r.title.toLowerCase().includes(q) ||
        r.ruleId.toLowerCase().includes(q) ||
        r.mitreTechniqueId.toLowerCase().includes(q) ||
        r.mitreTactic.toLowerCase().includes(q) ||
        r.description.toLowerCase().includes(q)
      );
    }

    if (this.severityFilter !== 'ALL') {
      list = list.filter(r => r.severity === this.severityFilter);
    }

    if (this.statusFilter !== 'ALL') {
      list = list.filter(r => r.status === this.statusFilter);
    }

    return list;
  });

  ngOnInit(): void {
    this.route.queryParams.subscribe(params => {
      if (params['tech']) {
        this.searchQuery = params['tech'];
      }
    });
  }

  selectRule(rule: SigmaRule): void {
    this.selectedRule = rule;
  }

  copyYaml(yaml: string): void {
    navigator.clipboard.writeText(yaml);
    this.state.showToast('Copied to Clipboard', 'Sigma YAML content copied.', 'success');
  }
}
