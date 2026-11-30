import { Component, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule, Router } from '@angular/router';
import { SecurityStateService } from '../../services/security-state.service';
import { AuthService } from '../../services/auth.service';
import { IconComponent } from '../../../shared/components/icon/icon.component';

@Component({
  selector: 'app-sidebar',
  standalone: true,
  imports: [CommonModule, RouterModule, IconComponent],
  template: `
    <aside class="w-64 h-screen bg-[#070b14] border-r border-[#1a2538] flex flex-col justify-between select-none z-30 shrink-0">
      <!-- Brand & Header -->
      <div>
        <div class="px-5 py-5 border-b border-[#1a2538] flex items-center justify-between">
          <div class="flex items-center gap-3">
            <div class="w-9 h-9 rounded-lg bg-sky-500/10 border border-sky-500/30 flex items-center justify-center text-sky-400 shadow-sm shadow-sky-500/20">
              <app-icon name="shield-check" [size]="20" [strokeWidth]="2"></app-icon>
            </div>
            <div>
              <div class="flex items-center gap-1.5">
                <span class="text-base font-bold tracking-wider text-slate-100 font-mono">ARGUS</span>
                <span class="text-[9px] font-semibold uppercase px-1.5 py-0.5 rounded bg-sky-500/20 text-sky-300 border border-sky-500/30">EDR</span>
              </div>
              <p class="text-[10px] text-slate-400 font-medium tracking-tight">Endpoint Security &amp; Forensics</p>
            </div>
          </div>
        </div>

        <!-- Section Label -->
        <div class="px-5 pt-4 pb-1">
          <span class="text-[10px] font-semibold tracking-wider text-slate-300 uppercase">Core Operations</span>
        </div>

        <!-- Navigation Menu -->
        <nav class="px-3 space-y-1">
          <!-- 1. Overview -->
          <a 
            routerLink="/" 
            routerLinkActive="bg-sky-500/15 text-sky-300 border-sky-500/40" 
            [routerLinkActiveOptions]="{exact: true}"
            class="flex items-center justify-between px-3 py-2 rounded-md text-xs font-medium text-slate-300 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent transition-all group">
            <div class="flex items-center gap-3">
              <app-icon name="layout-grid" [size]="16" classNames="text-slate-400 group-hover:text-slate-200 transition-colors"></app-icon>
              <span>Overview</span>
            </div>
          </a>

          <!-- 2. Endpoints -->
          <a 
            routerLink="/endpoints" 
            routerLinkActive="bg-sky-500/15 text-sky-300 border-sky-500/40" 
            class="flex items-center justify-between px-3 py-2 rounded-md text-xs font-medium text-slate-300 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent transition-all group">
            <div class="flex items-center gap-3">
              <app-icon name="monitor" [size]="16" classNames="text-slate-400 group-hover:text-slate-200 transition-colors"></app-icon>
              <span>Endpoints</span>
            </div>
            <span class="text-[11px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700/60">
              {{ state.onlineEndpoints() }}/{{ state.totalEndpoints() }}
            </span>
          </a>

          <!-- 3. Security Events -->
          <a 
            routerLink="/events" 
            routerLinkActive="bg-sky-500/15 text-sky-300 border-sky-500/40" 
            class="flex items-center justify-between px-3 py-2 rounded-md text-xs font-medium text-slate-300 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent transition-all group">
            <div class="flex items-center gap-3">
              <app-icon name="terminal" [size]="16" classNames="text-slate-400 group-hover:text-slate-200 transition-colors"></app-icon>
              <span>Security Events</span>
            </div>
            <span class="text-[11px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700/60">
              {{ state.events().length }}
            </span>
          </a>

          <!-- 4. Detection Rules -->
          <a 
            routerLink="/rules" 
            routerLinkActive="bg-sky-500/15 text-sky-300 border-sky-500/40" 
            class="flex items-center justify-between px-3 py-2 rounded-md text-xs font-medium text-slate-300 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent transition-all group">
            <div class="flex items-center gap-3">
              <app-icon name="file-code" [size]="16" classNames="text-slate-400 group-hover:text-slate-200 transition-colors"></app-icon>
              <span>Detection Rules</span>
            </div>
            <span class="text-[11px] font-mono px-1.5 py-0.5 rounded bg-sky-950/60 text-sky-300 border border-sky-800/40">
              {{ state.activeRulesCount() }}
            </span>
          </a>

          <!-- Section Label -->
          <div class="px-2 pt-3 pb-1">
            <span class="text-[10px] font-semibold tracking-wider text-slate-300 uppercase">Analysis &amp; Forensics</span>
          </div>

          <!-- 5. Incidents -->
          <a 
            routerLink="/incidents" 
            routerLinkActive="bg-sky-500/15 text-sky-300 border-sky-500/40" 
            class="flex items-center justify-between px-3 py-2 rounded-md text-xs font-medium text-slate-300 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent transition-all group">
            <div class="flex items-center gap-3">
              <app-icon name="alert-triangle" [size]="16" classNames="text-amber-400 group-hover:text-amber-300 transition-colors"></app-icon>
              <span>Incidents</span>
            </div>
            <span 
              *ngIf="state.criticalIncidentsCount() > 0" 
              class="text-[10px] font-bold px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 border border-red-500/40 animate-pulse">
              {{ state.criticalIncidentsCount() }} Active
            </span>
          </a>

          <!-- 6. Investigations -->
          <a 
            [routerLink]="['/investigations', 'inc-001']" 
            routerLinkActive="bg-sky-500/15 text-sky-300 border-sky-500/40" 
            class="flex items-center justify-between px-3 py-2 rounded-md text-xs font-medium text-slate-300 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent transition-all group">
            <div class="flex items-center gap-3">
              <app-icon name="git-branch" [size]="16" classNames="text-slate-400 group-hover:text-slate-200 transition-colors"></app-icon>
              <span>Investigations</span>
            </div>
            <span class="text-[10px] font-mono text-slate-400">INC-001</span>
          </a>

          <!-- 7. Forensic Evidence -->
          <a 
            routerLink="/evidence" 
            routerLinkActive="bg-sky-500/15 text-sky-300 border-sky-500/40" 
            class="flex items-center justify-between px-3 py-2 rounded-md text-xs font-medium text-slate-300 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent transition-all group">
            <div class="flex items-center gap-3">
              <app-icon name="database" [size]="16" classNames="text-slate-400 group-hover:text-slate-200 transition-colors"></app-icon>
              <span>Forensic Evidence</span>
            </div>
            <span class="text-[11px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700/60">
              {{ state.evidence().length }}
            </span>
          </a>

          <!-- 8. Reports -->
          <a 
            routerLink="/reports" 
            routerLinkActive="bg-sky-500/15 text-sky-300 border-sky-500/40" 
            class="flex items-center justify-between px-3 py-2 rounded-md text-xs font-medium text-slate-300 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent transition-all group">
            <div class="flex items-center gap-3">
              <app-icon name="bar-chart-2" [size]="16" classNames="text-slate-400 group-hover:text-slate-200 transition-colors"></app-icon>
              <span>Reports</span>
            </div>
          </a>
        </nav>
      </div>

      <!-- Bottom Panel: Status, Settings & User Profile -->
      <div class="p-3 border-t border-[#1a2538] space-y-3 bg-[#05080f]/60">
        <!-- System Engine Status Indicator -->
        <div class="px-2.5 py-2 rounded bg-[#0e1626] border border-[#1e2d47] text-[11px]">
          <div class="flex items-center justify-between">
            <span class="text-slate-400 font-medium">Sysmon &amp; Sigma</span>
            <div class="flex items-center gap-1.5">
              <span class="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
              <span class="text-[10px] font-mono text-emerald-400 font-semibold">ACTIVE</span>
            </div>
          </div>
          <div class="mt-1 flex items-center justify-between text-[10px] text-slate-400">
            <span>Correlation Engine</span>
            <span class="font-mono text-sky-400">v2.4.1</span>
          </div>
        </div>

        <!-- User Profile & Quick Settings -->
        <div class="flex items-center justify-between px-1">
          <div class="flex items-center gap-2.5 min-w-0">
            <div class="w-8 h-8 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center text-sky-400 font-semibold text-xs shrink-0 font-mono">
              {{ auth.currentUser()?.avatarInitials || 'AS' }}
            </div>
            <div class="min-w-0">
              <div class="text-xs font-medium text-slate-200 truncate">{{ auth.currentUser()?.displayName || 'Aarya' }}</div>
              <div class="text-[10px] text-slate-400 truncate">{{ auth.currentUser()?.role || 'Lead Forensic Analyst' }}</div>
            </div>
          </div>

          <div class="flex items-center gap-0.5">
            <button 
              (click)="toggleSettingsModal()"
              title="System Configuration"
              class="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800/80 rounded transition-colors">
              <app-icon name="settings" [size]="14"></app-icon>
            </button>
            <button 
              (click)="onLogout()"
              title="Sign Out / Lock Terminal"
              class="p-1.5 text-slate-400 hover:text-red-400 hover:bg-red-500/10 rounded transition-colors">
              <app-icon name="log-out" [size]="14"></app-icon>
            </button>
          </div>
        </div>
      </div>
    </aside>

    <!-- Settings Modal -->
    <div 
      *ngIf="showSettingsModal" 
      class="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
      <div class="bg-[#0e1626] border border-[#253755] rounded-xl max-w-md w-full shadow-2xl p-5 text-slate-200">
        <div class="flex items-center justify-between border-b border-slate-800 pb-3">
          <div class="flex items-center gap-2">
            <app-icon name="settings" [size]="18" classNames="text-sky-400"></app-icon>
            <h3 class="text-sm font-semibold text-slate-100">ARGUS SOC Configuration</h3>
          </div>
          <button (click)="toggleSettingsModal()" class="text-slate-400 hover:text-slate-100">
            <app-icon name="x" [size]="16"></app-icon>
          </button>
        </div>

        <div class="mt-4 space-y-4 text-xs">
          <div>
            <label class="block text-slate-400 mb-1">Telemetry Ingestion Engine</label>
            <div class="p-2.5 rounded bg-slate-900 border border-slate-800 text-slate-300 font-mono text-[11px]">
              Microsoft-Windows-Sysmon/Operational (Schema 4.90)
            </div>
          </div>

          <div>
            <label class="block text-slate-400 mb-1">Detection Logic Standard</label>
            <div class="p-2.5 rounded bg-slate-900 border border-slate-800 text-slate-300 font-mono text-[11px]">
              Sigma HQ Standard Specification 2.0 (MITRE ATT&amp;CK v14.1)
            </div>
          </div>

          <div>
            <label class="block text-slate-400 mb-1">Evidence Cryptographic Verification</label>
            <div class="p-2.5 rounded bg-slate-900 border border-slate-800 text-slate-300 font-mono text-[11px]">
              SHA-256 (Strict Local Integrity Hash Standard)
            </div>
          </div>

          <div>
            <div class="flex items-center justify-between mb-1">
              <label class="text-slate-400">PostgreSQL Database (Supabase)</label>
              <span class="text-[9px] font-mono px-1.5 py-0.2 rounded bg-emerald-500/20 text-emerald-400 border border-emerald-500/30">
                CONFIGURED
              </span>
            </div>
            <div class="p-2.5 rounded bg-slate-900 border border-slate-800 font-mono text-[10px] space-y-1">
              <div class="text-slate-300 truncate"><span class="text-slate-400">Host:</span> db.xyezqajnjmnlfqjlylbk.supabase.co:5432</div>
              <div class="text-slate-300"><span class="text-slate-400">Database:</span> postgres &bull; <span class="text-slate-400">User:</span> postgres</div>
              <div class="text-sky-400 text-[9px]">Schema: supabase/schema.sql (RLS Protected)</div>
            </div>
          </div>

          <div class="pt-2 flex justify-between items-center text-[11px] text-slate-400">
            <span>Environment Build</span>
            <span class="font-mono text-slate-300">ARGUS-MTECH-2026.11</span>
          </div>
        </div>

        <div class="mt-5 pt-3 border-t border-slate-800 flex justify-end">
          <button 
            (click)="toggleSettingsModal()"
            class="px-4 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-medium text-xs transition-colors">
            Close Settings
          </button>
        </div>
      </div>
    </div>
  `
})
export class SidebarComponent {
  state = inject(SecurityStateService);
  auth = inject(AuthService);
  showSettingsModal = false;

  toggleSettingsModal(): void {
    this.showSettingsModal = !this.showSettingsModal;
  }

  onLogout(): void {
    this.state.showToast('Session Terminated', 'Forensic workstation locked. Signed out successfully.', 'info');
    this.auth.logout();
  }
}
