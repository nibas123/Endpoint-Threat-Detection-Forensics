import { Component, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { SecurityStateService } from '../../../core/services/security-state.service';
import { IconComponent } from '../icon/icon.component';

@Component({
  selector: 'app-toast-container',
  standalone: true,
  imports: [CommonModule, IconComponent],
  template: `
    <div class="fixed bottom-4 right-4 z-[60] flex flex-col gap-2 max-w-sm pointer-events-none">
      <div
        *ngFor="let toast of state.toasts()"
        class="pointer-events-auto argus-popover flex items-start gap-2.5 p-3 animate-argus-slide-up">
        <span
          class="mt-1 w-2 h-2 rounded-full shrink-0"
          [style.backgroundColor]="dotColor(toast.type)">
        </span>

        <div class="flex-1 min-w-0">
          <div class="flex items-center justify-between gap-2">
            <h4 class="text-xs font-semibold text-ink-primary truncate">{{ toast.title }}</h4>
            <span class="text-[10px] font-mono text-ink-muted tabular-nums shrink-0">{{ toast.timestamp }}</span>
          </div>
          <p class="text-xs text-ink-secondary mt-0.5 leading-snug">{{ toast.message }}</p>
        </div>

        <button
          type="button"
          (click)="state.dismissToast(toast.id)"
          aria-label="Dismiss notification"
          class="shrink-0 p-1 text-ink-muted hover:text-ink-primary hover:bg-surface-hover rounded transition-colors">
          <app-icon name="x" [size]="13"></app-icon>
        </button>
      </div>
    </div>
  `
})
export class ToastContainerComponent {
  state = inject(SecurityStateService);

  dotColor(type: string): string {
    switch (type) {
      case 'error':
        return 'var(--sev-critical-dot)';
      case 'warning':
        return 'var(--sev-medium-dot)';
      case 'success':
        return 'var(--sev-healthy-dot)';
      default:
        return 'var(--accent)';
    }
  }
}
