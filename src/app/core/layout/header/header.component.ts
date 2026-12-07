import { Component, inject, OnInit, OnDestroy, ElementRef, ViewChild, HostListener, computed } from '@angular/core';
import { CommonModule } from '@angular/common';
import { Router, NavigationEnd, RouterModule } from '@angular/router';
import { filter } from 'rxjs/operators';
import { SecurityStateService } from '../../services/security-state.service';
import { AuthService } from '../../services/auth.service';
import { UiLayoutService } from '../../services/ui-layout.service';
import { IconComponent } from '../../../shared/components/icon/icon.component';
import { ThemeSwitcherComponent } from '../../../shared/components/ui/theme-switcher.component';
import { SeverityBadgeComponent } from '../../../shared/components/ui/severity-badge.component';

interface QuickSearchHit {
  type: 'Endpoint' | 'Incident' | 'Rule' | 'Evidence';
  label: string;
  sublabel: string;
  route: any[];
  queryParams?: Record<string, string>;
}

@Component({
  selector: 'app-header',
  standalone: true,
  imports: [CommonModule, RouterModule, IconComponent, ThemeSwitcherComponent, SeverityBadgeComponent],
  template: `
    <div class="bg-surface border-b border-line sticky top-0 z-30 shrink-0">
      <header class="h-12 px-3 sm:px-4 lg:px-6 flex items-center justify-between gap-2 sm:gap-3">
        <!-- Left: Mobile Hamburger + Breadcrumb -->
        <div class="flex items-center gap-2 min-w-0">
          <button
            type="button"
            (click)="ui.toggleMobileSidebar()"
            [attr.aria-expanded]="ui.mobileSidebarOpen()"
            aria-label="Open navigation menu"
            class="lg:hidden min-w-[36px] min-h-[36px] inline-flex items-center justify-center rounded text-ink-secondary hover:text-ink-primary hover:bg-surface-hover transition-colors">
            <app-icon name="menu" [size]="16"></app-icon>
          </button>

          <nav class="flex items-center gap-1.5 text-xs min-w-0" aria-label="Breadcrumb">
            <a routerLink="/" class="text-ink-secondary hover:text-ink-primary font-medium transition-colors hidden sm:inline">
              ARGUS
            </a>
            <app-icon name="chevron-right" [size]="12" classNames="text-ink-muted hidden sm:inline shrink-0"></app-icon>
            <span class="text-ink-primary font-semibold truncate">{{ currentPageTitle }}</span>
          </nav>
        </div>

        <!-- Center: Integrated Global Search with Quick Jump (Desktop / Tablet) -->
        <div class="relative hidden sm:block flex-1 max-w-md mx-2">
          <div class="relative flex items-center">
            <span class="absolute left-2.5 text-ink-muted pointer-events-none flex items-center">
              <app-icon name="search" [size]="13"></app-icon>
            </span>
            <input
              #searchInput
              type="text"
              [value]="state.globalSearchTerm()"
              (focus)="searchFocused = true"
              (input)="onSearchInput($event)"
              placeholder="Search hosts, incidents, rules, SHA-512..."
              aria-label="Global search"
              class="argus-input w-full pl-8 pr-12 py-1 text-xs" />
            <div class="absolute right-2 flex items-center gap-1">
              <button
                *ngIf="state.globalSearchTerm()"
                type="button"
                (click)="clearSearch()"
                aria-label="Clear global search"
                class="p-0.5 rounded text-ink-muted hover:text-ink-primary">
                <app-icon name="x" [size]="12"></app-icon>
              </button>
              <kbd
                *ngIf="!state.globalSearchTerm()"
                class="hidden sm:inline-block text-[10px] font-mono text-ink-muted bg-surface border border-line px-1.5 py-0.2 rounded">
                /
              </kbd>
            </div>
          </div>

          <!-- Quick Results Popover -->
          <div
            *ngIf="searchFocused && state.globalSearchTerm().trim().length > 0"
            class="argus-popover absolute left-0 right-0 mt-1.5 z-50 overflow-hidden animate-argus-slide-up">
            <div class="px-3 py-1.5 bg-surface-secondary border-b border-line flex items-center justify-between text-[10.5px] text-ink-secondary">
              <span>Quick Search Matches</span>
              <span class="font-mono">{{ quickResults().length }} found</span>
            </div>

            <div *ngIf="quickResults().length > 0" class="max-h-72 overflow-y-auto divide-y divide-line-subtle">
              <button
                *ngFor="let hit of quickResults()"
                type="button"
                (click)="navigateHit(hit)"
                class="w-full px-3 py-2 text-left hover:bg-surface-hover flex items-center justify-between gap-2 transition-colors">
                <div class="min-w-0">
                  <div class="text-xs font-medium text-ink-primary truncate">{{ hit.label }}</div>
                  <div class="text-[11px] font-mono text-ink-secondary truncate">{{ hit.sublabel }}</div>
                </div>
                <span class="px-1.5 py-0.5 rounded text-[10px] font-medium bg-surface-secondary border border-line text-ink-secondary shrink-0">
                  {{ hit.type }}
                </span>
              </button>
            </div>

            <div *ngIf="quickResults().length === 0" class="p-4 text-center text-xs text-ink-secondary">
              No matching endpoints, incidents, rules, or artifacts.
            </div>
          </div>
        </div>

        <!-- Right: Mobile Search Trigger, Status, Clock, Theme Switcher, Notifications, User -->
        <div class="flex items-center gap-1.5 sm:gap-3 shrink-0">
          <!-- Mobile Search Toggle -->
          <button
            type="button"
            (click)="toggleMobileSearch($event)"
            [attr.aria-expanded]="mobileSearchOpen"
            aria-label="Toggle search bar"
            class="sm:hidden min-w-[36px] min-h-[36px] inline-flex items-center justify-center rounded-md text-ink-secondary hover:text-ink-primary hover:bg-surface-hover transition-colors">
            <app-icon [name]="mobileSearchOpen ? 'x' : 'search'" [size]="15"></app-icon>
          </button>

          <!-- Endpoint Monitoring Status -->
          <div
            class="hidden xl:flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-surface-secondary border border-line text-[11px] font-mono text-ink-secondary tabular-nums"
            title="Active Windows Sysmon endpoint agents">
            <span class="w-1.5 h-1.5 rounded-full" style="background-color: var(--sev-healthy-dot);"></span>
            <span class="text-ink-primary font-medium">{{ state.onlineEndpoints() }}/{{ state.totalEndpoints() }}</span>
            <span>online</span>
          </div>

          <!-- Live UTC Clock -->
          <div class="hidden md:flex items-center gap-1.5 px-2 py-1 rounded text-[11px] font-mono text-ink-secondary tabular-nums">
            <app-icon name="clock" [size]="12" classNames="text-ink-muted"></app-icon>
            <span>{{ currentUtcTime }}</span>
          </div>

          <!-- Theme Selector -->
          <app-theme-switcher [compact]="true" class="hidden sm:inline-flex"></app-theme-switcher>

          <!-- Notifications Dropdown -->
          <div class="relative">
            <button
              type="button"
              (click)="toggleNotifications($event)"
              [attr.aria-expanded]="showNotifications"
              aria-label="Security notifications"
              class="relative min-w-[36px] min-h-[36px] sm:min-w-[32px] sm:min-h-[32px] inline-flex items-center justify-center rounded-md text-ink-secondary hover:text-ink-primary hover:bg-surface-hover transition-colors">
              <app-icon name="bell" [size]="15"></app-icon>
              <span
                *ngIf="state.criticalIncidentsCount() > 0"
                class="absolute top-1.5 right-1.5 w-1.5 h-1.5 rounded-full"
                style="background-color: var(--sev-critical-dot);">
              </span>
            </button>

            <div
              *ngIf="showNotifications"
              class="argus-popover absolute right-[-2.75rem] sm:right-0 mt-1.5 w-[calc(100vw-1.5rem)] max-w-80 sm:w-80 z-50 overflow-hidden animate-argus-slide-up">
              <div class="px-3.5 py-2.5 bg-surface-secondary border-b border-line flex items-center justify-between">
                <span class="text-xs font-semibold text-ink-primary">
                  Priority Alerts ({{ state.activeThreatsCount() }})
                </span>
                <button
                  type="button"
                  (click)="clearNotifications()"
                  class="text-[11px] text-accent-text hover:underline font-medium">
                  Mark read
                </button>
              </div>

              <div class="max-h-72 overflow-y-auto divide-y divide-line-subtle">
                <div
                  *ngFor="let inc of state.incidents().slice(0, 4)"
                  [routerLink]="['/investigations', inc.id]"
                  (click)="showNotifications = false"
                  class="px-3.5 py-2.5 hover:bg-surface-hover transition-colors cursor-pointer">
                  <div class="flex items-center justify-between gap-2 mb-1">
                    <span class="text-[11px] font-mono font-semibold text-accent-text">{{ inc.incidentNumber }}</span>
                    <app-severity-badge [severity]="inc.severity"></app-severity-badge>
                  </div>
                  <p class="text-xs text-ink-primary font-medium line-clamp-1">{{ inc.title }}</p>
                  <div class="mt-1 flex items-center gap-2 text-[10.5px] font-mono text-ink-secondary">
                    <span>{{ inc.hostname }}</span>
                    <span>&bull;</span>
                    <span>{{ inc.correlatedEventIds.length }} {{ inc.correlatedEventIds.length === 1 ? 'event' : 'events' }}</span>
                  </div>
                </div>
              </div>

              <div class="px-3 py-2 border-t border-line bg-surface-secondary text-center">
                <a
                  routerLink="/incidents"
                  (click)="showNotifications = false"
                  class="text-[11px] font-medium text-accent-text hover:underline">
                  View all correlated incidents &rarr;
                </a>
              </div>
            </div>
          </div>

          <!-- User Profile Menu -->
          <div class="relative">
            <button
              type="button"
              (click)="toggleUserMenu($event)"
              [attr.aria-expanded]="showUserMenu"
              aria-label="User profile menu"
              class="min-h-[36px] sm:min-h-[32px] flex items-center gap-2 pl-2 border-l border-line hover:opacity-85 transition-opacity">
              <div class="w-6 h-6 rounded-full bg-accent text-white flex items-center justify-center font-semibold text-[10px] font-mono">
                {{ auth.currentUser()?.avatarInitials || 'AS' }}
              </div>
              <span class="hidden lg:inline text-xs font-medium text-ink-primary">
                {{ auth.currentUser()?.displayName || 'Aarya' }}
              </span>
              <app-icon name="chevron-down" [size]="12" classNames="text-ink-muted hidden lg:inline"></app-icon>
            </button>

            <div
              *ngIf="showUserMenu"
              class="argus-popover absolute right-0 mt-1.5 w-60 z-50 p-1.5 animate-argus-slide-up">
              <div class="px-2.5 py-2 border-b border-line-subtle mb-1">
                <div class="text-xs font-semibold text-ink-primary">{{ auth.currentUser()?.displayName || 'Aarya' }}</div>
                <div class="text-[11px] text-ink-secondary">{{ auth.currentUser()?.role || 'Lead Forensic Investigator' }}</div>
                <div class="text-[10px] font-mono text-ink-muted mt-0.5">{{ auth.currentUser()?.clearanceLevel || 'TS-SCI Clearance' }}</div>
              </div>

              <!-- Mobile Theme Switcher inside menu -->
              <div class="sm:hidden px-2.5 py-1.5 flex items-center justify-between border-b border-line-subtle mb-1">
                <span class="text-[11px] text-ink-secondary">Theme</span>
                <app-theme-switcher [compact]="true"></app-theme-switcher>
              </div>

              <button
                type="button"
                (click)="openSettingsFromMenu()"
                class="w-full px-2.5 py-2 sm:py-1.5 rounded text-left text-xs text-ink-primary hover:bg-surface-hover flex items-center gap-2 transition-colors">
                <app-icon name="settings" [size]="13" classNames="text-ink-secondary"></app-icon>
                <span>Console Settings</span>
              </button>

              <button
                type="button"
                (click)="logout()"
                class="w-full px-2.5 py-2 sm:py-1.5 rounded text-left text-xs hover:bg-surface-hover flex items-center gap-2 transition-colors"
                style="color: var(--sev-critical-text);">
                <app-icon name="log-out" [size]="13"></app-icon>
                <span>Sign Out</span>
              </button>
            </div>
          </div>
        </div>
      </header>

      <!-- Mobile Expandable Global Search Bar -->
      <div *ngIf="mobileSearchOpen" class="sm:hidden px-3 pb-2.5 pt-0.5 border-t border-line-subtle relative">
        <div class="relative flex items-center">
          <span class="absolute left-2.5 text-ink-muted pointer-events-none flex items-center">
            <app-icon name="search" [size]="13"></app-icon>
          </span>
          <input
            #mobileSearchInput
            type="text"
            [value]="state.globalSearchTerm()"
            (focus)="searchFocused = true"
            (input)="onSearchInput($event)"
            placeholder="Search hosts, incidents, rules, SHA-512..."
            aria-label="Global search mobile"
            class="argus-input w-full pl-8 pr-8 py-1.5 text-xs" />
          <button
            *ngIf="state.globalSearchTerm()"
            type="button"
            (click)="clearSearch()"
            aria-label="Clear mobile search"
            class="absolute right-2 p-1 rounded text-ink-muted hover:text-ink-primary">
            <app-icon name="x" [size]="13"></app-icon>
          </button>
        </div>

        <div
          *ngIf="searchFocused && state.globalSearchTerm().trim().length > 0"
          class="argus-popover absolute left-3 right-3 mt-1.5 z-50 overflow-hidden animate-argus-slide-up">
          <div class="px-3 py-1.5 bg-surface-secondary border-b border-line flex items-center justify-between text-[10.5px] text-ink-secondary">
            <span>Quick Search Matches</span>
            <span class="font-mono">{{ quickResults().length }} found</span>
          </div>
          <div *ngIf="quickResults().length > 0" class="max-h-64 overflow-y-auto divide-y divide-line-subtle">
            <button
              *ngFor="let hit of quickResults()"
              type="button"
              (click)="navigateHit(hit)"
              class="w-full px-3 py-2 text-left hover:bg-surface-hover flex items-center justify-between gap-2 transition-colors">
              <div class="min-w-0">
                <div class="text-xs font-medium text-ink-primary truncate">{{ hit.label }}</div>
                <div class="text-[11px] font-mono text-ink-secondary truncate">{{ hit.sublabel }}</div>
              </div>
              <span class="px-1.5 py-0.5 rounded text-[10px] font-medium bg-surface-secondary border border-line text-ink-secondary shrink-0">
                {{ hit.type }}
              </span>
            </button>
          </div>
          <div *ngIf="quickResults().length === 0" class="p-4 text-center text-xs text-ink-secondary">
            No matching endpoints, incidents, rules, or artifacts.
          </div>
        </div>
      </div>
    </div>
  `
})
export class HeaderComponent implements OnInit, OnDestroy {
  state = inject(SecurityStateService);
  auth = inject(AuthService);
  ui = inject(UiLayoutService);
  router = inject(Router);
  private hostRef = inject(ElementRef);

  @ViewChild('searchInput') searchInput?: ElementRef<HTMLInputElement>;

  currentPageTitle: string = 'Overview';
  currentUtcTime: string = '';
  showNotifications: boolean = false;
  showUserMenu: boolean = false;
  searchFocused: boolean = false;
  mobileSearchOpen: boolean = false;
  private clockTimer: any;

  quickResults = computed<QuickSearchHit[]>(() => {
    const q = this.state.globalSearchTerm().trim().toLowerCase();
    if (!q) return [];

    const hits: QuickSearchHit[] = [];

    for (const ep of this.state.endpoints()) {
      if (
        ep.hostname.toLowerCase().includes(q) ||
        ep.ipAddress.toLowerCase().includes(q) ||
        ep.loggedInUser.toLowerCase().includes(q)
      ) {
        hits.push({
          type: 'Endpoint',
          label: ep.hostname,
          sublabel: `${ep.ipAddress} · ${ep.agentStatus}`,
          route: ['/endpoints', ep.id]
        });
      }
    }

    for (const inc of this.state.incidents()) {
      if (
        inc.incidentNumber.toLowerCase().includes(q) ||
        inc.title.toLowerCase().includes(q) ||
        inc.hostname.toLowerCase().includes(q)
      ) {
        hits.push({
          type: 'Incident',
          label: `${inc.incidentNumber} — ${inc.title}`,
          sublabel: `${inc.hostname} · ${inc.severity}`,
          route: ['/investigations', inc.id]
        });
      }
    }

    for (const rule of this.state.rules()) {
      if (
        rule.ruleId.toLowerCase().includes(q) ||
        rule.title.toLowerCase().includes(q) ||
        rule.mitreTechniqueId.toLowerCase().includes(q)
      ) {
        hits.push({
          type: 'Rule',
          label: `${rule.ruleId} — ${rule.title}`,
          sublabel: `${rule.mitreTechniqueId} · ${rule.severity}`,
          route: ['/rules'],
          queryParams: { tech: rule.ruleId }
        });
      }
    }

    for (const ev of this.state.evidence()) {
      if (
        ev.evidenceId.toLowerCase().includes(q) ||
        ev.fileName.toLowerCase().includes(q) ||
        ev.sha512Hash.toLowerCase().includes(q)
      ) {
        hits.push({
          type: 'Evidence',
          label: `${ev.evidenceId} — ${ev.fileName}`,
          sublabel: `${ev.hostname} · ${ev.sha512Hash.slice(0, 16)}...`,
          route: ['/evidence']
        });
      }
    }

    return hits.slice(0, 8);
  });

  ngOnInit(): void {
    this.updateClock();
    this.clockTimer = setInterval(() => this.updateClock(), 1000);

    this.router.events
      .pipe(filter(event => event instanceof NavigationEnd))
      .subscribe(() => {
        this.updatePageTitle();
        this.searchFocused = false;
        this.showNotifications = false;
        this.showUserMenu = false;
      });
    this.updatePageTitle();
  }

  ngOnDestroy(): void {
    if (this.clockTimer) {
      clearInterval(this.clockTimer);
    }
  }

  @HostListener('document:keydown', ['$event'])
  onKeydown(event: KeyboardEvent): void {
    const target = event.target as HTMLElement | null;
    const isInput = target?.tagName === 'INPUT' || target?.tagName === 'TEXTAREA' || target?.tagName === 'SELECT';

    if ((event.key === '/' && !isInput) || ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k')) {
      event.preventDefault();
      this.searchInput?.nativeElement.focus();
      this.searchFocused = true;
    } else if (event.key === 'Escape') {
      this.searchFocused = false;
      this.showNotifications = false;
      this.showUserMenu = false;
    }
  }

  @HostListener('document:click', ['$event'])
  onDocumentClick(event: MouseEvent): void {
    if (!this.hostRef.nativeElement.contains(event.target)) {
      this.searchFocused = false;
      this.showNotifications = false;
      this.showUserMenu = false;
    }
  }

  private updateClock(): void {
    const now = new Date();
    const h = String(now.getUTCHours()).padStart(2, '0');
    const m = String(now.getUTCMinutes()).padStart(2, '0');
    const s = String(now.getUTCSeconds()).padStart(2, '0');
    this.currentUtcTime = `${h}:${m}:${s} UTC`;
  }

  private updatePageTitle(): void {
    const url = this.router.url.split('?')[0];
    if (url === '/' || url === '') {
      this.currentPageTitle = 'Overview';
    } else if (url.startsWith('/endpoints/')) {
      this.currentPageTitle = 'Endpoint Telemetry';
    } else if (url.startsWith('/endpoints')) {
      this.currentPageTitle = 'Endpoints';
    } else if (url.startsWith('/events')) {
      this.currentPageTitle = 'Security Events';
    } else if (url.startsWith('/rules')) {
      this.currentPageTitle = 'Detection Rules';
    } else if (url.startsWith('/incidents')) {
      this.currentPageTitle = 'Incidents';
    } else if (url.startsWith('/investigations')) {
      this.currentPageTitle = 'Investigation Workspace';
    } else if (url.startsWith('/evidence')) {
      this.currentPageTitle = 'Forensic Evidence';
    } else if (url.startsWith('/reports')) {
      this.currentPageTitle = 'Reports';
    } else if (url.startsWith('/sim')) {
      this.currentPageTitle = 'Attack Simulation Lab';
    }
  }

  onSearchInput(event: Event): void {
    const val = (event.target as HTMLInputElement).value;
    this.state.globalSearchTerm.set(val);
    this.searchFocused = true;
  }

  clearSearch(): void {
    this.state.globalSearchTerm.set('');
    this.searchFocused = false;
  }

  navigateHit(hit: QuickSearchHit): void {
    this.searchFocused = false;
    this.mobileSearchOpen = false;
    this.state.globalSearchTerm.set('');
    this.router.navigate(hit.route, { queryParams: hit.queryParams });
  }

  toggleMobileSearch(event: Event): void {
    event.stopPropagation();
    this.mobileSearchOpen = !this.mobileSearchOpen;
    if (this.mobileSearchOpen) {
      this.showNotifications = false;
      this.showUserMenu = false;
      this.searchFocused = true;
    } else {
      this.searchFocused = false;
    }
  }

  toggleNotifications(event: Event): void {
    event.stopPropagation();
    this.showNotifications = !this.showNotifications;
    if (this.showNotifications) {
      this.showUserMenu = false;
      this.searchFocused = false;
    }
  }

  toggleUserMenu(event: Event): void {
    event.stopPropagation();
    this.showUserMenu = !this.showUserMenu;
    if (this.showUserMenu) {
      this.showNotifications = false;
      this.searchFocused = false;
    }
  }

  clearNotifications(): void {
    this.showNotifications = false;
    this.state.showToast('Notifications Read', 'All active security alerts marked as reviewed.', 'info');
  }

  openSettingsFromMenu(): void {
    this.showUserMenu = false;
    this.ui.openSettings();
  }

  logout(): void {
    this.showUserMenu = false;
    this.state.showToast('Session Ended', 'Terminal locked. Redirecting to login...', 'info');
    this.auth.logout();
  }
}
