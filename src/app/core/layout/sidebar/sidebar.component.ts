import { Component, DestroyRef, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { NavigationEnd, Router, RouterModule } from '@angular/router';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { filter } from 'rxjs/operators';
import { SecurityStateService } from '../../services/security-state.service';
import { AuthService } from '../../services/auth.service';
import { UiLayoutService } from '../../services/ui-layout.service';
import { IconComponent } from '../../../shared/components/icon/icon.component';
import { ModalComponent } from '../../../shared/components/ui/modal.component';
import { ThemeSwitcherComponent } from '../../../shared/components/ui/theme-switcher.component';
import { environment } from '../../../../environments/environment';

interface NavItem {
  label: string;
  route: string | any[];
  icon: string;
  exact?: boolean;
  badge?: () => string | number | null;
  badgeTone?: 'neutral' | 'critical' | 'accent';
}

interface NavGroup {
  title: string;
  items: NavItem[];
}

@Component({
  selector: 'app-sidebar',
  standalone: true,
  imports: [CommonModule, RouterModule, IconComponent, ModalComponent, ThemeSwitcherComponent],
  template: `
    <!-- Mobile Backdrop -->
    <div
      *ngIf="ui.mobileSidebarOpen()"
      (click)="ui.closeMobileSidebar()"
      class="fixed inset-0 z-40 lg:hidden animate-argus-fade"
      style="background-color: var(--bg-overlay);">
    </div>

    <!-- Sidebar Rail -->
    <aside
      class="fixed lg:static inset-y-0 left-0 z-50 h-screen bg-sidebar border-r border-line flex-col justify-between select-none shrink-0 transition-[width,transform] duration-200 ease-out"
      [ngClass]="[
        ui.sidebarCollapsed() ? 'lg:w-[58px]' : 'lg:w-[232px]',
        ui.mobileSidebarOpen() ? 'flex translate-x-0 w-[232px]' : 'hidden lg:flex -translate-x-full lg:translate-x-0'
      ]">

      <!-- Top: Brand Header + Navigation -->
      <div class="flex flex-col min-h-0 flex-1">
        <!-- Brand Header -->
        <div
          class="h-12 px-3 border-b border-line flex items-center shrink-0"
          [ngClass]="ui.sidebarCollapsed() ? 'lg:justify-center justify-between' : 'justify-between'">
          <a
            routerLink="/"
            (click)="ui.closeMobileSidebar()"
            class="flex items-center gap-2.5 min-w-0 group">
            <div class="w-7 h-7 rounded-md bg-accent-soft border border-accent-border flex items-center justify-center text-accent shrink-0">
              <app-icon name="shield-check" [size]="15" [strokeWidth]="2"></app-icon>
            </div>
            <div
              class="min-w-0 transition-opacity duration-150"
              [class.lg:hidden]="ui.sidebarCollapsed()">
              <div class="text-[13px] font-semibold tracking-tight text-ink-primary leading-none">ARGUS</div>
              <div class="text-[10px] text-ink-secondary truncate mt-0.5 leading-none">Endpoint Security &amp; Forensics</div>
            </div>
          </a>

          <!-- Collapse Toggle (Desktop) -->
          <button
            *ngIf="!ui.sidebarCollapsed()"
            type="button"
            (click)="ui.toggleSidebar()"
            title="Collapse sidebar"
            class="hidden lg:inline-flex p-1 rounded text-ink-muted hover:text-ink-primary hover:bg-surface-hover transition-colors">
            <app-icon name="panel-left-close" [size]="15"></app-icon>
          </button>

          <!-- Close Button (Mobile) -->
          <button
            type="button"
            (click)="ui.closeMobileSidebar()"
            aria-label="Close navigation menu"
            class="lg:hidden min-w-[36px] min-h-[36px] flex items-center justify-center rounded text-ink-muted hover:text-ink-primary hover:bg-surface-hover">
            <app-icon name="x" [size]="15"></app-icon>
          </button>
        </div>

        <!-- Expand Button Row when Collapsed -->
        <div *ngIf="ui.sidebarCollapsed()" class="hidden lg:flex justify-center py-2 border-b border-line-subtle">
          <button
            type="button"
            (click)="ui.toggleSidebar()"
            title="Expand sidebar"
            class="p-1.5 rounded text-ink-muted hover:text-ink-primary hover:bg-surface-hover transition-colors">
            <app-icon name="panel-left-open" [size]="15"></app-icon>
          </button>
        </div>

        <!-- Navigation Groups -->
        <nav class="flex-1 overflow-y-auto px-2 py-3 space-y-4" aria-label="Primary navigation">
          <div *ngFor="let group of navGroups" class="space-y-0.5">
            <!-- Group Header -->
            <div
              class="px-2.5 pb-1 text-[10px] font-semibold tracking-wider text-ink-muted uppercase"
              [class.lg:hidden]="ui.sidebarCollapsed()">
              {{ group.title }}
            </div>
            <div
              *ngIf="ui.sidebarCollapsed()"
              class="hidden lg:block h-px bg-line-subtle mx-2 my-1.5">
            </div>

            <!-- Nav Links -->
            <a
              *ngFor="let item of group.items"
              [routerLink]="item.route"
              routerLinkActive="argus-nav-active"
              [routerLinkActiveOptions]="{ exact: !!item.exact }"
              (click)="ui.closeMobileSidebar()"
              [title]="ui.sidebarCollapsed() ? item.label : ''"
              class="argus-nav-item relative group flex items-center justify-between px-2.5 py-2 sm:py-1.5 rounded-md text-[12.5px] font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-hover transition-colors duration-150"
              [ngClass]="ui.sidebarCollapsed() ? 'lg:justify-center lg:px-0' : ''">
              <div class="flex items-center gap-2.5 min-w-0">
                <app-icon
                  [name]="item.icon"
                  [size]="15"
                  classNames="shrink-0 nav-icon transition-colors">
                </app-icon>
                <span class="truncate" [class.lg:hidden]="ui.sidebarCollapsed()">{{ item.label }}</span>
              </div>

              <!-- Live Counter Badge -->
              <ng-container *ngIf="item.badge && item.badge() !== null">
                <span
                  [class.lg:hidden]="ui.sidebarCollapsed()"
                  class="ml-2 px-1.5 py-0.2 rounded text-[10.5px] font-mono tabular-nums shrink-0"
                  [ngStyle]="getBadgeStyle(item.badgeTone || 'neutral')">
                  {{ item.badge() }}
                </span>
              </ng-container>

              <!-- Collapsed Floating Tooltip -->
              <div
                *ngIf="ui.sidebarCollapsed()"
                class="hidden lg:group-hover:flex items-center gap-2 fixed left-[64px] z-50 px-2.5 py-1 rounded bg-surface border border-line text-xs font-medium text-ink-primary whitespace-nowrap pointer-events-none"
                style="box-shadow: var(--shadow-popover);">
                <span>{{ item.label }}</span>
                <span *ngIf="item.badge && item.badge() !== null" class="font-mono text-[10px] text-ink-secondary">
                  ({{ item.badge() }})
                </span>
              </div>
            </a>
          </div>
        </nav>
      </div>

      <!-- Bottom: Monitoring Summary + Profile + Settings -->
      <div class="p-2.5 border-t border-line space-y-2 shrink-0">
        <!-- Sensor Engine Status (hidden when collapsed) -->
        <div
          [class.lg:hidden]="ui.sidebarCollapsed()"
          class="px-2.5 py-2 rounded-md bg-surface-secondary border border-line-subtle flex items-center justify-between text-[11px]">
          <div class="flex items-center gap-2 min-w-0">
            <span class="w-1.5 h-1.5 rounded-full shrink-0" style="background-color: var(--sev-healthy-dot);"></span>
            <span class="text-ink-secondary truncate">Sysmon Sensor</span>
          </div>
          <span class="font-mono text-[10.5px] text-ink-primary tabular-nums">v15.11</span>
        </div>

        <!-- User Profile & Settings Row -->
        <div
          class="flex items-center gap-1.5"
          [ngClass]="ui.sidebarCollapsed() ? 'lg:flex-col lg:justify-center justify-between' : 'justify-between'">
          <div class="flex items-center gap-2 min-w-0 px-1 py-0.5">
            <div class="w-7 h-7 rounded-full bg-accent-soft border border-accent-border flex items-center justify-center text-accent-text font-semibold text-[11px] font-mono shrink-0">
              {{ auth.currentUser()?.avatarInitials || 'AS' }}
            </div>
            <div class="min-w-0" [class.lg:hidden]="ui.sidebarCollapsed()">
              <div class="text-xs font-medium text-ink-primary truncate leading-tight">
                {{ auth.currentUser()?.displayName || 'Aarya' }}
              </div>
              <div class="text-[10.5px] text-ink-secondary truncate leading-tight" [title]="auth.currentUser()?.role || 'Lead Forensic Investigator'">
                {{ compactRole(auth.currentUser()?.role) }}
              </div>
            </div>
          </div>

          <div class="flex items-center gap-0.5 shrink-0">
            <button
              type="button"
              (click)="ui.openSettings()"
              title="Console Settings"
              aria-label="Console Settings"
              class="p-1.5 rounded text-ink-secondary hover:text-ink-primary hover:bg-surface-hover transition-colors">
              <app-icon name="settings" [size]="14"></app-icon>
            </button>
            <button
              type="button"
              (click)="onLogout()"
              title="Sign Out"
              aria-label="Sign Out"
              class="p-1.5 rounded text-ink-secondary hover:text-[color:var(--sev-critical-text)] hover:bg-surface-hover transition-colors">
              <app-icon name="log-out" [size]="14"></app-icon>
            </button>
          </div>
        </div>
      </div>
    </aside>

    <!-- Settings Modal -->
    <app-modal
      [open]="ui.settingsModalOpen()"
      title="ARGUS Console Settings"
      icon="settings"
      size="md"
      (close)="ui.closeSettings()">
      <div class="space-y-4">
        <!-- Theme Selection -->
        <div class="flex items-center justify-between gap-4 pb-3 border-b border-line-subtle">
          <div>
            <div class="text-xs font-semibold text-ink-primary">Interface Appearance</div>
            <div class="text-[11px] text-ink-secondary mt-0.5">Choose Light, Dark, or follow system preference.</div>
          </div>
          <app-theme-switcher></app-theme-switcher>
        </div>

        <!-- Telemetry Configuration -->
        <div class="space-y-2.5">
          <div>
            <label class="block text-[11px] font-medium text-ink-secondary mb-1">Telemetry Ingestion Engine</label>
            <div class="px-2.5 py-2 rounded bg-surface-inset border border-line text-ink-primary font-mono text-[11px]">
              Microsoft-Windows-Sysmon/Operational (Schema 4.90)
            </div>
          </div>

          <div>
            <label class="block text-[11px] font-medium text-ink-secondary mb-1">Detection Logic Standard</label>
            <div class="px-2.5 py-2 rounded bg-surface-inset border border-line text-ink-primary font-mono text-[11px]">
              Sigma HQ Specification 2.0 (MITRE ATT&amp;CK v14.1)
            </div>
          </div>

          <div>
            <label class="block text-[11px] font-medium text-ink-secondary mb-1">Evidence Integrity Hashing</label>
            <div class="px-2.5 py-2 rounded bg-surface-inset border border-line text-ink-primary font-mono text-[11px]">
              SHA-512 (Web Crypto &amp; Endpoint Agent Digest)
            </div>
          </div>

          <div>
            <div class="flex items-center justify-between mb-1">
              <label class="text-[11px] font-medium text-ink-secondary">PostgreSQL Database (Supabase)</label>
              <span
                class="text-[10px] font-mono px-1.5 py-0.2 rounded border"
                style="color: var(--sev-healthy-text); background-color: var(--sev-healthy-bg); border-color: var(--sev-healthy-border);">
                {{ state.dbHydrated() ? 'CONNECTED' : 'SYNCING' }}
              </span>
            </div>
            <div class="px-2.5 py-2 rounded bg-surface-inset border border-line font-mono text-[10.5px] space-y-0.5 text-ink-secondary">
              <div class="truncate"><span class="text-ink-muted">Host:</span> db.xyezqajnjmnlfqjlylbk.supabase.co:5432</div>
              <div><span class="text-ink-muted">Database:</span> postgres &bull; <span class="text-ink-muted">Schema:</span> supabase/schema.sql</div>
            </div>
          </div>
        </div>

        <div class="pt-3 border-t border-line-subtle flex items-center justify-between">
          <span class="text-[11px] font-mono text-ink-muted">Build {{ buildId }}</span>
          <button
            type="button"
            (click)="ui.closeSettings()"
            class="px-3.5 py-1.5 rounded bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors">
            Done
          </button>
        </div>
      </div>
    </app-modal>
  `,
  styles: [`
    .argus-nav-active {
      background-color: var(--bg-surface-secondary);
      color: var(--text-primary);
    }
    .argus-nav-active::before {
      content: '';
      position: absolute;
      left: 0;
      top: 5px;
      bottom: 5px;
      width: 2.5px;
      border-radius: 2px;
      background-color: var(--accent);
    }
    .argus-nav-active ::ng-deep .nav-icon {
      color: var(--accent);
    }
  `]
})
export class SidebarComponent {
  state = inject(SecurityStateService);
  auth = inject(AuthService);
  ui = inject(UiLayoutService);
  readonly buildId = environment.buildId;
  private router = inject(Router);
  private destroyRef = inject(DestroyRef);

  constructor() {
    this.router.events
      .pipe(
        filter(e => e instanceof NavigationEnd),
        takeUntilDestroyed(this.destroyRef)
      )
      .subscribe(() => this.ui.closeMobileSidebar());
  }

  compactRole(role?: string): string {
    if (!role || role === 'Lead Forensic Investigator') return 'Lead Investigator';
    return role;
  }

  navGroups: NavGroup[] = [
    {
      title: 'Monitor',
      items: [
        { label: 'Overview', route: '/', icon: 'layout-grid', exact: true },
        {
          label: 'Endpoints',
          route: '/endpoints',
          icon: 'monitor',
          badge: () => `${this.state.onlineEndpoints()}/${this.state.totalEndpoints()}`,
          badgeTone: 'neutral'
        },
        {
          label: 'Security Events',
          route: '/events',
          icon: 'terminal',
          badge: () => this.state.events().length,
          badgeTone: 'neutral'
        },
        {
          label: 'Detection Rules',
          route: '/rules',
          icon: 'file-code',
          badge: () => this.state.activeRulesCount(),
          badgeTone: 'accent'
        }
      ]
    },
    {
      title: 'Investigate',
      items: [
        {
          label: 'Incidents',
          route: '/incidents',
          icon: 'alert-triangle',
          badge: () => {
            const c = this.state.criticalIncidentsCount();
            return c > 0 ? c : null;
          },
          badgeTone: 'critical'
        },
        {
          label: 'Investigations',
          route: ['/investigations', 'inc-001'],
          icon: 'git-branch'
        },
        {
          label: 'Forensic Evidence',
          route: '/evidence',
          icon: 'database',
          badge: () => this.state.evidence().length,
          badgeTone: 'neutral'
        }
      ]
    },
    {
      title: 'Report',
      items: [
        { label: 'Reports', route: '/reports', icon: 'bar-chart-2' }
      ]
    }
  ];

  getBadgeStyle(tone: 'neutral' | 'critical' | 'accent'): Record<string, string> {
    if (tone === 'critical') {
      return {
        color: 'var(--sev-critical-text)',
        backgroundColor: 'var(--sev-critical-bg)'
      };
    }
    if (tone === 'accent') {
      return {
        color: 'var(--accent-text)',
        backgroundColor: 'var(--accent-soft)'
      };
    }
    return {
      color: 'var(--text-secondary)',
      backgroundColor: 'var(--bg-surface-secondary)'
    };
  }

  onLogout(): void {
    this.ui.closeMobileSidebar();
    this.state.showToast('Session Terminated', 'Forensic workstation locked. Signed out successfully.', 'info');
    this.auth.logout();
  }
}
