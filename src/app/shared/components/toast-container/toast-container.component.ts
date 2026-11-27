import { Component, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { SecurityStateService } from '../../../core/services/security-state.service';
import { IconComponent } from '../icon/icon.component';

@Component({
  selector: 'app-toast-container',
  standalone: true,
  imports: [CommonModule, IconComponent],
  template: `
    <div class="fixed bottom-5 right-5 z-50 flex flex-col gap-2.5 max-w-sm pointer-events-none">
      <div 
        *ngFor="let toast of state.toasts()" 
        class="pointer-events-auto flex items-start gap-3 p-3.5 rounded-lg border shadow-xl backdrop-blur-md transition-all duration-300 animate-slide-in"
        [ngClass]="{
          'bg-slate-900/95 border-red-500/40 text-red-200': toast.type === 'error',
          'bg-slate-900/95 border-amber-500/40 text-amber-200': toast.type === 'warning',
          'bg-slate-900/95 border-emerald-500/40 text-emerald-200': toast.type === 'success',
          'bg-slate-900/95 border-sky-500/40 text-sky-200': toast.type === 'info'
        }">
        
        <div class="mt-0.5 shrink-0">
          <app-icon 
            [name]="toast.type === 'error' ? 'alert-triangle' : (toast.type === 'warning' ? 'alert-circle' : (toast.type === 'success' ? 'shield-check' : 'activity'))" 
            [size]="18"
            [classNames]="toast.type === 'error' ? 'text-red-400' : (toast.type === 'warning' ? 'text-amber-400' : (toast.type === 'success' ? 'text-emerald-400' : 'text-sky-400'))">
          </app-icon>
        </div>

        <div class="flex-1 min-w-0">
          <div class="flex items-center justify-between gap-2">
            <h4 class="text-xs font-semibold text-slate-100 tracking-wide">{{ toast.title }}</h4>
            <span class="text-[10px] text-slate-400 tabular-nums">{{ toast.timestamp }}</span>
          </div>
          <p class="text-xs text-slate-300 mt-0.5 leading-relaxed">{{ toast.message }}</p>
        </div>

        <button 
          (click)="state.dismissToast(toast.id)"
          class="shrink-0 p-1 text-slate-400 hover:text-slate-200 rounded transition-colors">
          <app-icon name="x" [size]="14"></app-icon>
        </button>
      </div>
    </div>
  `
})
export class ToastContainerComponent {
  state = inject(SecurityStateService);
}
