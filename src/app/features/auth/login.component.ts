import { Component, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { Router, ActivatedRoute } from '@angular/router';
import { AuthService } from '../../core/services/auth.service';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';

@Component({
  selector: 'app-login',
  standalone: true,
  imports: [CommonModule, FormsModule, IconComponent],
  template: `
    <div class="min-h-screen bg-[#070a12] text-slate-200 flex flex-col justify-between items-center p-4 relative overflow-hidden font-sans">
      <!-- Background subtle cyber grid & glow effects -->
      <div class="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-sky-950/30 via-transparent to-transparent pointer-events-none"></div>
      <div class="absolute -top-40 -left-40 w-96 h-96 bg-sky-600/10 rounded-full blur-3xl pointer-events-none"></div>
      <div class="absolute -bottom-40 -right-40 w-96 h-96 bg-blue-600/10 rounded-full blur-3xl pointer-events-none"></div>

      <!-- Top Header Brand -->
      <div class="w-full max-w-md pt-8 flex items-center justify-between z-10">
        <div class="flex items-center gap-2.5">
          <div class="w-8 h-8 rounded-lg bg-sky-500/10 border border-sky-500/30 flex items-center justify-center text-sky-400 shadow-sm shadow-sky-500/20">
            <app-icon name="shield-check" [size]="18"></app-icon>
          </div>
          <div>
            <span class="font-mono text-base font-bold tracking-widest text-slate-100">ARGUS</span>
            <span class="text-[9px] uppercase font-semibold px-1.5 py-0.2 rounded bg-sky-500/20 text-sky-300 border border-sky-500/30 ml-1.5">
              SEC-OPS
            </span>
          </div>
        </div>

        <div class="flex items-center gap-1.5 text-[11px] font-mono text-emerald-400 bg-emerald-500/10 px-2.5 py-1 rounded-full border border-emerald-500/20">
          <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
          <span>Engine v2.4 Online</span>
        </div>
      </div>

      <!-- Main Login Card -->
      <div class="w-full max-w-md my-auto z-10 py-6">
        <div class="bg-[#0c1322] border border-[#1b263b] rounded-2xl p-6 sm:p-8 shadow-2xl space-y-6 relative">
          <!-- Card Header -->
          <div class="text-center space-y-1.5">
            <h1 class="text-lg font-bold text-slate-100 tracking-tight">
              Investigator Authentication
            </h1>
            <p class="text-xs text-slate-400 leading-relaxed">
              Unified Rule-Based Threat Detection, Event Correlation &amp; Digital Forensics
            </p>
          </div>

          <!-- Error Alert Banner -->
          <div 
            *ngIf="errorMessage" 
            class="p-3 rounded-lg bg-red-500/15 border border-red-500/40 text-red-200 text-xs flex items-start gap-2.5 animate-fadeIn">
            <app-icon name="alert-triangle" [size]="16" classNames="text-red-400 shrink-0 mt-0.5"></app-icon>
            <div>
              <div class="font-bold text-[11px]">Authentication Denied</div>
              <div class="text-[11px] text-red-300/90 mt-0.5">{{ errorMessage }}</div>
            </div>
          </div>

          <!-- Login Form -->
          <form (ngSubmit)="onSubmit()" class="space-y-4">
            <!-- Username Input -->
            <div class="space-y-1.5">
              <label class="block text-xs font-semibold text-slate-300">
                Analyst Identity / Call-sign
              </label>
              <div class="relative flex items-center">
                <span class="absolute left-3 text-slate-400 pointer-events-none">
                  <app-icon name="user" [size]="15"></app-icon>
                </span>
                <input 
                  type="text" 
                  name="username"
                  [(ngModel)]="username" 
                  required
                  placeholder="e.g. aarya" 
                  autocomplete="username"
                  class="w-full bg-[#070b14] border border-[#1e2d47] focus:border-sky-500 focus:ring-1 focus:ring-sky-500 rounded-lg pl-9 pr-3 py-2 text-xs text-slate-100 placeholder-slate-500 font-mono transition-colors outline-none" />
              </div>
            </div>

            <!-- Password Input -->
            <div class="space-y-1.5">
              <div class="flex items-center justify-between">
                <label class="block text-xs font-semibold text-slate-300">
                  Security Clearance Passkey
                </label>
                <button 
                  type="button" 
                  (click)="showPassword = !showPassword"
                  class="text-[11px] text-sky-400 hover:text-sky-300 transition-colors">
                  {{ showPassword ? 'Hide' : 'Show' }}
                </button>
              </div>
              <div class="relative flex items-center">
                <span class="absolute left-3 text-slate-400 pointer-events-none">
                  <app-icon name="lock" [size]="15"></app-icon>
                </span>
                <input 
                  [type]="showPassword ? 'text' : 'password'" 
                  name="password"
                  [(ngModel)]="password" 
                  required
                  placeholder="Clearance key" 
                  autocomplete="current-password"
                  class="w-full bg-[#070b14] border border-[#1e2d47] focus:border-sky-500 focus:ring-1 focus:ring-sky-500 rounded-lg pl-9 pr-3 py-2 text-xs text-slate-100 placeholder-slate-500 font-mono transition-colors outline-none" />
              </div>
            </div>

            <!-- Remember & Hint -->
            <div class="flex items-center justify-between text-[11px] text-slate-400 pt-1">
              <label class="flex items-center gap-2 cursor-pointer select-none">
                <input 
                  type="checkbox" 
                  name="rememberMe"
                  [(ngModel)]="rememberMe"
                  class="rounded bg-[#070b14] border-slate-700 text-sky-500 focus:ring-0 focus:ring-offset-0 cursor-pointer" />
                <span>Retain forensic session</span>
              </label>
              <span class="text-slate-400 font-mono text-[10px]">TS-SCI Clearance</span>
            </div>

            <!-- Submit Button -->
            <button 
              type="submit" 
              [disabled]="isLoading"
              class="w-full py-2.5 px-4 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold text-xs tracking-wide transition-all shadow-md shadow-sky-600/20 hover:shadow-sky-500/30 flex items-center justify-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed">
              <app-icon *ngIf="!isLoading" name="shield" [size]="15"></app-icon>
              <app-icon *ngIf="isLoading" name="refresh-cw" [size]="15" classNames="animate-spin"></app-icon>
              <span>{{ isLoading ? 'Verifying Credentials...' : 'Authenticate to SOC Console' }}</span>
            </button>
          </form>

          <!-- Quick Fill Demo Card (Presentation Mode) -->
          <div class="border-t border-slate-800/80 pt-4 space-y-2.5">
            <div class="flex items-center justify-between text-[11px]">
              <span class="text-slate-400 font-mono font-medium">Academic Presentation Demo:</span>
              <span class="text-[10px] text-sky-400 font-mono">1-Click Quick Fill</span>
            </div>

            <button 
              type="button" 
              (click)="quickFill('aarya', 'password123')"
              class="w-full p-2.5 rounded-lg bg-[#070b14] hover:bg-[#111a2e] border border-slate-800 hover:border-sky-500/50 text-left transition-all flex items-center justify-between group">
              <div class="flex items-center gap-2.5">
                <div class="w-6 h-6 rounded bg-sky-500/20 text-sky-400 flex items-center justify-center font-mono font-bold text-[10px]">
                  AS
                </div>
                <div>
                  <div class="text-xs font-semibold text-slate-200 group-hover:text-sky-300 transition-colors">
                    Aarya &bull; Lead Forensic Investigator
                  </div>
                  <div class="text-[10px] text-slate-400 font-mono">
                    User: <strong class="text-slate-300">aarya</strong> &bull; Pass: <strong class="text-slate-300">password123</strong>
                  </div>
                </div>
              </div>
              <app-icon name="chevron-right" [size]="14" classNames="text-slate-400 group-hover:text-sky-400 transition-colors"></app-icon>
            </button>
          </div>
        </div>

        <!-- Terminal Security Notice -->
        <p class="text-[10px] text-center text-slate-400 mt-4 font-mono leading-relaxed max-w-sm mx-auto">
          RESTRICTED ACCESS &bull; Monitored by ARGUS EDR &amp; Sysmon v15.11. All logins are cryptographically logged for forensic chain of custody.
        </p>
      </div>

      <!-- Bottom Footer -->
      <div class="w-full max-w-md pb-4 text-center text-[10px] text-slate-400 font-mono z-10 border-t border-slate-900 pt-3">
        SENTINEL / ARGUS Platform &bull; M.Tech Cybersecurity Project &bull; Lead: Aarya
      </div>
    </div>
  `
})
export class LoginComponent {
  private auth = inject(AuthService);
  private state = inject(SecurityStateService);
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
      this.errorMessage = 'Please enter both username and passkey.';
      return;
    }

    this.isLoading = true;
    this.errorMessage = '';

    setTimeout(() => {
      const res = this.auth.login(this.username, this.password);
      this.isLoading = false;

      if (res.success) {
        this.state.showToast(
          'Authentication Verified',
          `Welcome, ${this.auth.currentUser()?.displayName}. Forensic terminal unlocked.`,
          'success'
        );
        const returnUrl = this.route.snapshot.queryParams['returnUrl'] || '/';
        this.router.navigateByUrl(returnUrl);
      } else {
        this.errorMessage = res.message || 'Authentication failed. Please verify credentials.';
      }
    }, 400);
  }

  quickFill(u: string, p: string): void {
    this.username = u;
    this.password = p;
    this.onSubmit();
  }
}
