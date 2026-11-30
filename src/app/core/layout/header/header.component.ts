import { Component, inject, OnInit, OnDestroy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { Router, NavigationEnd, RouterModule } from '@angular/router';
import { filter } from 'rxjs/operators';
import { SecurityStateService } from '../../services/security-state.service';
import { AuthService } from '../../services/auth.service';
import { IconComponent } from '../../../shared/components/icon/icon.component';

@Component({
  selector: 'app-header',
  standalone: true,
  imports: [CommonModule, RouterModule, IconComponent],
  template: `
    <header class="h-16 bg-[#080d17]/95 backdrop-blur border-b border-[#1a2538] px-6 flex items-center justify-between sticky top-0 z-20">
      <!-- Left: Breadcrumbs & Page Title -->
      <div class="flex items-center gap-3">
        <div class="flex items-center gap-2 text-xs text-slate-400">
          <span class="hover:text-slate-300 font-mono">ARGUS</span>
          <app-icon name="chevron-right" [size]="12" classNames="text-slate-400"></app-icon>
          <span class="text-slate-100 font-medium capitalize">{{ currentPageTitle }}</span>
        </div>
      </div>

      <!-- Center: Global Search -->
      <div class="flex-1 max-w-md mx-6">
        <div class="relative">
          <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
            <app-icon name="search" [size]="14"></app-icon>
          </div>
          <input 
            type="text" 
            [value]="state.globalSearchTerm()"
            (input)="onSearchInput($event)"
            placeholder="Search endpoints, events, Sigma rules, incidents, SHA-256..."
            class="w-full pl-9 pr-4 py-1.5 bg-[#0e1626] border border-[#1e2d47] focus:border-sky-500/60 focus:ring-1 focus:ring-sky-500/40 rounded-lg text-xs text-slate-200 placeholder-slate-400 focus:outline-none transition-all">
          <kbd *ngIf="!state.globalSearchTerm()" class="absolute right-3 top-2 text-[10px] font-mono text-slate-300 bg-slate-800/80 px-1.5 py-0.5 rounded border border-slate-700/60">
            ESC
          </kbd>
        </div>
      </div>

      <!-- Right: Status, Clock, Notifications & User -->
      <div class="flex items-center gap-4">
        <!-- Live Monitoring Status Badge -->
        <div class="hidden lg:flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs font-medium">
          <span class="relative flex h-2 w-2">
            <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
            <span class="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
          </span>
          <span class="text-[11px] font-mono tracking-wider">LIVE MONITORING: {{ state.onlineEndpoints() }}/{{ state.totalEndpoints() }} ONLINE</span>
        </div>

        <!-- Live UTC Clock -->
        <div class="hidden sm:flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#0e1626] border border-[#1e2d47] text-slate-300 text-xs font-mono">
          <app-icon name="clock" [size]="13" classNames="text-slate-400"></app-icon>
          <span>{{ currentUtcTime }}</span>
        </div>

        <!-- Notifications Dropdown -->
        <div class="relative">
          <button 
            (click)="toggleNotifications()"
            class="p-2 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 relative transition-colors">
            <app-icon name="bell" [size]="17"></app-icon>
            <span 
              *ngIf="state.criticalIncidentsCount() > 0" 
              class="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-red-500 animate-pulse">
            </span>
          </button>

          <!-- Notification Panel -->
          <div 
            *ngIf="showNotifications" 
            class="absolute right-0 mt-2 w-80 bg-[#0e1626] border border-[#253755] rounded-xl shadow-2xl z-50 overflow-hidden">
            <div class="p-3 border-b border-slate-800 flex items-center justify-between">
              <span class="text-xs font-semibold text-slate-100">Security Alerts ({{ state.activeThreatsCount() }})</span>
              <span class="text-[10px] text-sky-400 hover:underline cursor-pointer" (click)="clearNotifications()">Mark read</span>
            </div>

            <div class="max-h-72 overflow-y-auto divide-y divide-slate-800/60">
              <div 
                *ngFor="let inc of state.incidents().slice(0, 4)" 
                class="p-3 hover:bg-slate-800/40 transition-colors cursor-pointer"
                [routerLink]="['/investigations', inc.id]"
                (click)="showNotifications = false">
                <div class="flex items-center justify-between">
                  <span class="text-[11px] font-mono font-semibold" [ngClass]="inc.severity === 'Critical' ? 'text-red-400' : 'text-amber-400'">
                    {{ inc.severity }} – {{ inc.incidentNumber }}
                  </span>
                  <span class="text-[10px] text-slate-400">{{ inc.firstObserved.split(' ')[1] }}</span>
                </div>
                <p class="text-xs text-slate-300 mt-1 line-clamp-1">{{ inc.title }}</p>
                <div class="mt-1 flex items-center gap-2 text-[10px] text-slate-400 font-mono">
                  <span>{{ inc.hostname }}</span>
                  <span>&bull;</span>
                  <span>{{ inc.correlatedEventIds.length }} events</span>
                </div>
              </div>
            </div>

            <div class="p-2 border-t border-slate-800 text-center bg-slate-900/60">
              <a routerLink="/incidents" (click)="showNotifications = false" class="text-[11px] text-sky-400 hover:text-sky-300 font-medium">
                View All Correlated Incidents &rarr;
              </a>
            </div>
          </div>
        </div>

        <!-- User Profile Chip with Dropdown -->
        <div class="relative">
          <button 
            (click)="showUserMenu = !showUserMenu"
            class="flex items-center gap-2 pl-2 border-l border-slate-800 hover:opacity-90 transition-opacity">
            <div class="w-8 h-8 rounded-full bg-gradient-to-tr from-sky-600 to-indigo-600 flex items-center justify-center text-white font-semibold text-xs shadow-inner font-mono">
              {{ auth.currentUser()?.avatarInitials || 'AS' }}
            </div>
            <div class="hidden xl:block text-left">
              <div class="text-xs font-medium text-slate-200">{{ auth.currentUser()?.displayName || 'Aarya' }}</div>
              <div class="text-[10px] text-slate-400">{{ auth.currentUser()?.role || 'Lead Investigator' }}</div>
            </div>
          </button>

          <!-- User Menu Dropdown -->
          <div 
            *ngIf="showUserMenu" 
            class="absolute right-0 mt-2 w-56 bg-[#0e1626] border border-[#253755] rounded-xl shadow-2xl z-50 p-2 text-xs">
            <div class="p-2 border-b border-slate-800">
              <div class="font-bold text-slate-200">{{ auth.currentUser()?.displayName || 'Aarya' }}</div>
              <div class="text-[10px] text-slate-400 font-mono mt-0.5">{{ auth.currentUser()?.clearanceLevel || 'TS-SCI Clearance' }}</div>
            </div>
            <button 
              (click)="logout()"
              class="w-full mt-1.5 p-2 rounded-lg text-left text-red-400 hover:bg-red-500/10 flex items-center gap-2 transition-colors font-medium text-xs">
              <app-icon name="log-out" [size]="14"></app-icon>
              <span>Lock Workstation / Sign Out</span>
            </button>
          </div>
        </div>
      </div>
    </header>
  `
})
export class HeaderComponent implements OnInit, OnDestroy {
  state = inject(SecurityStateService);
  auth = inject(AuthService);
  router = inject(Router);

  currentPageTitle: string = 'Overview';
  currentUtcTime: string = '';
  showNotifications: boolean = false;
  showUserMenu: boolean = false;
  private clockTimer: any;

  logout(): void {
    this.showUserMenu = false;
    this.state.showToast('Session Ended', 'Terminal locked. Redirecting to login...', 'info');
    this.auth.logout();
  }

  ngOnInit(): void {
    this.updateClock();
    this.clockTimer = setInterval(() => this.updateClock(), 1000);

    this.router.events
      .pipe(filter(event => event instanceof NavigationEnd))
      .subscribe(() => {
        this.updatePageTitle();
      });
    this.updatePageTitle();
  }

  ngOnDestroy(): void {
    if (this.clockTimer) {
      clearInterval(this.clockTimer);
    }
  }

  updateClock(): void {
    const now = new Date();
    this.currentUtcTime = now.toUTCString().slice(17, 25) + ' UTC';
  }

  updatePageTitle(): void {
    const url = this.router.url;
    if (url === '/' || url === '') {
      this.currentPageTitle = 'Security Operations Overview';
    } else if (url.startsWith('/endpoints')) {
      this.currentPageTitle = 'Monitored Windows Endpoints';
    } else if (url.startsWith('/events')) {
      this.currentPageTitle = 'Security Telemetry & Event Explorer';
    } else if (url.startsWith('/rules')) {
      this.currentPageTitle = 'Sigma Threat Detection Rules';
    } else if (url.startsWith('/incidents')) {
      this.currentPageTitle = 'Correlated Security Incidents';
    } else if (url.startsWith('/investigations')) {
      this.currentPageTitle = 'Digital Forensics Investigation Workspace';
    } else if (url.startsWith('/evidence')) {
      this.currentPageTitle = 'Forensic Evidence & Artifact Integrity';
    } else if (url.startsWith('/reports')) {
      this.currentPageTitle = 'Forensic Incident & Threat Reports';
    } else if (url.startsWith('/sim')) {
      this.currentPageTitle = 'Endpoint Attack Simulation Lab';
    } else {
      this.currentPageTitle = 'Security Operations';
    }
  }

  onSearchInput(event: Event): void {
    const target = event.target as HTMLInputElement;
    this.state.globalSearchTerm.set(target.value);
  }

  toggleNotifications(): void {
    this.showNotifications = !this.showNotifications;
  }

  clearNotifications(): void {
    this.showNotifications = false;
    this.state.showToast('Alerts Marked as Read', 'Notification queue acknowledged.', 'info');
  }
}
