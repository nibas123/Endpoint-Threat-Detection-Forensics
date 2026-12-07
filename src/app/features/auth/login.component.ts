import { Component, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { Router, ActivatedRoute } from '@angular/router';
import { AuthService } from '../../core/services/auth.service';
import { SecurityStateService } from '../../core/services/security-state.service';
import { ThemeService } from '../../core/services/theme.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { ThemeSwitcherComponent } from '../../shared/components/ui/theme-switcher.component';

@Component({
  selector: 'app-login',
  standalone: true,
  imports: [CommonModule, FormsModule, IconComponent, ThemeSwitcherComponent],
  template: `
    <div class="min-h-screen bg-app text-ink-primary flex flex-col justify-between items-center p-4 font-sans">
      <!-- Top Bar -->
      <div class="w-full max-w-sm pt-6 flex items-center justify-between">
        <div class="flex items-center gap-2">
          <div class="w-7 h-7 rounded-md bg-accent-soft border border-accent-border flex items-center justify-center text-accent">
            <app-icon name="shield-check" [size]="15"></app-icon>
          </div>
          <span class="text-sm font-semibold tracking-tight text-ink-primary">ARGUS</span>
        </div>

        <app-theme-switcher [compact]="true"></app-theme-switcher>
      </div>

      <!-- Auth Panel -->
      <div class="w-full max-w-sm my-auto py-8">
        <div class="argus-panel p-6 space-y-5">
          <div class="space-y-1">
            <h1 class="text-lg font-semibold text-ink-primary tracking-tight">
              Sign in to ARGUS
            </h1>
            <p class="text-xs text-ink-secondary leading-relaxed">
              Endpoint Security, Sigma Detection &amp; Digital Forensics Console
            </p>
          </div>

          <!-- Error Notice -->
          <div
            *ngIf="errorMessage"
            class="p-2.5 rounded-md border text-xs flex items-start gap-2 animate-argus-fade"
            style="color: var(--sev-critical-text); background-color: var(--sev-critical-bg); border-color: var(--sev-critical-border);">
            <app-icon name="alert-triangle" [size]="14" classNames="shrink-0 mt-0.5"></app-icon>
            <span>{{ errorMessage }}</span>
          </div>

          <!-- Credentials Form -->
          <form (ngSubmit)="onSubmit()" class="space-y-3.5">
            <div class="space-y-1">
              <label for="username" class="block text-xs font-medium text-ink-primary">
                Analyst username
              </label>
              <input
                id="username"
                type="text"
                name="username"
                [(ngModel)]="username"
                required
                placeholder="aarya"
                autocomplete="username"
                class="argus-input w-full px-3 py-2 text-xs font-mono" />
            </div>

            <div class="space-y-1">
              <div class="flex items-center justify-between">
                <label for="password" class="block text-xs font-medium text-ink-primary">
                  Passkey
                </label>
                <button
                  type="button"
                  (click)="showPassword = !showPassword"
                  class="px-2 py-1 -mr-1 text-[11px] text-accent-text hover:underline">
                  {{ showPassword ? 'Hide' : 'Show' }}
                </button>
              </div>
              <input
                id="password"
                [type]="showPassword ? 'text' : 'password'"
                name="password"
                [(ngModel)]="password"
                required
                placeholder="Enter clearance passkey"
                autocomplete="current-password"
                class="argus-input w-full px-3 py-2 text-xs font-mono" />
            </div>

            <div class="flex items-center justify-between text-[11px] text-ink-secondary pt-0.5">
              <label class="flex items-center gap-2 py-1 cursor-pointer select-none">
                <input
                  type="checkbox"
                  name="rememberMe"
                  [(ngModel)]="rememberMe"
                  class="rounded border-line text-accent focus:ring-0 cursor-pointer" />
                <span>Keep forensic session</span>
              </label>
              <span class="font-mono text-[10.5px] text-ink-muted">TS-SCI</span>
            </div>

            <button
              type="submit"
              [disabled]="isLoading"
              class="w-full min-h-[40px] py-2.5 px-3 rounded-md bg-accent hover:bg-accent-hover text-white font-medium text-xs transition-colors flex items-center justify-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed">
              <app-icon *ngIf="isLoading" name="refresh-cw" [size]="13" classNames="animate-spin"></app-icon>
              <span>{{ isLoading ? 'Verifying...' : 'Sign in' }}</span>
            </button>
          </form>

          <!-- Presentation Demo Quick Access -->
          <div class="pt-3.5 border-t border-line-subtle space-y-2">
            <div class="flex items-center justify-between text-[11px] text-ink-secondary">
              <span>Demo credentials</span>
              <span class="font-mono text-[10.5px] text-ink-muted">1-click fill</span>
            </div>

            <button
              type="button"
              (click)="quickFill('aarya', 'password123')"
              class="w-full p-2.5 rounded-md bg-surface-secondary hover:bg-surface-hover border border-line text-left transition-colors flex items-center justify-between group">
              <div class="flex items-center gap-2.5 min-w-0">
                <div class="w-6 h-6 rounded-full bg-accent-soft border border-accent-border text-accent-text flex items-center justify-center font-mono font-semibold text-[10px] shrink-0">
                  AS
                </div>
                <div class="min-w-0">
                  <div class="text-xs font-medium text-ink-primary truncate">Aarya &middot; Lead Investigator</div>
                  <div class="text-[10.5px] font-mono text-ink-secondary truncate">aarya / password123</div>
                </div>
              </div>
              <app-icon name="chevron-right" [size]="14" classNames="text-ink-muted group-hover:text-ink-primary transition-colors"></app-icon>
            </button>
          </div>
        </div>

        <p class="text-[11px] text-center text-ink-muted mt-4 leading-relaxed">
          Simulated telemetry console for endpoint threat detection and forensic analysis.
        </p>
      </div>

      <!-- Footer -->
      <div class="w-full max-w-sm pb-4 text-center text-[11px] text-ink-muted border-t border-line-subtle pt-3">
        ARGUS &middot; Endpoint Security &amp; Forensics
      </div>
    </div>
  `
})
export class LoginComponent {
  private auth = inject(AuthService);
  private state = inject(SecurityStateService);
  private _theme = inject(ThemeService);
  private router = inject(Router);
  private route = inject(ActivatedRoute);

  username = '';
  password = '';
  showPassword = false;
  rememberMe = true;
  isLoading = false;
  errorMessage = '';

  onSubmit(): void {
    if (!this.username || !this.password) {
      this.errorMessage = 'Enter both analyst username and passkey.';
      return;
    }

    this.isLoading = true;
    this.errorMessage = '';

    setTimeout(() => {
      const res = this.auth.login(this.username, this.password);
      this.isLoading = false;

      if (res.success) {
        this.state.showToast(
          'Authenticated',
          `Signed in as ${this.auth.currentUser()?.displayName}.`,
          'success'
        );
        const returnUrl = this.route.snapshot.queryParams['returnUrl'] || '/';
        this.router.navigateByUrl(returnUrl);
      } else {
        this.errorMessage = res.message || 'Authentication failed.';
      }
    }, 250);
  }

  quickFill(u: string, p: string): void {
    this.username = u;
    this.password = p;
    this.onSubmit();
  }
}
