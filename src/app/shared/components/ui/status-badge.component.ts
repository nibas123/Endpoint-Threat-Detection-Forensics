import { Component, Input } from '@angular/core';
import { CommonModule } from '@angular/common';

@Component({
  selector: 'app-status-badge',
  standalone: true,
  imports: [CommonModule],
  template: `
    <span
      class="inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-[11px] font-medium leading-4 whitespace-nowrap border"
      [ngStyle]="badgeStyle">
      <span
        *ngIf="showDot"
        class="w-1.5 h-1.5 rounded-full shrink-0"
        [style.backgroundColor]="dotColor">
      </span>
      <span>{{ status }}</span>
    </span>
  `
})
export class StatusBadgeComponent {
  @Input({ required: true }) status: string = 'Online';
  @Input() showDot: boolean = true;

  private get tokenKey(): string {
    const s = (this.status || '').toLowerCase();
    if (s === 'online' || s === 'active' || s === 'resolved' || s === 'contained' || s.includes('verified')) {
      return 'healthy';
    }
    if (s === 'at risk' || s === 'compromised') {
      return 'critical';
    }
    if (s === 'under investigation' || s === 'new') {
      return 'medium';
    }
    if (s === 'investigating') {
      return 'low';
    }
    return 'info';
  }

  get dotColor(): string {
    if (this.status === 'Investigating') return 'var(--accent)';
    return `var(--sev-${this.tokenKey}-dot)`;
  }

  get badgeStyle(): Record<string, string> {
    if (this.status === 'Investigating') {
      return {
        color: 'var(--accent-text)',
        backgroundColor: 'var(--accent-soft)',
        borderColor: 'var(--accent-border)'
      };
    }
    const k = this.tokenKey;
    return {
      color: `var(--sev-${k}-text)`,
      backgroundColor: `var(--sev-${k}-bg)`,
      borderColor: `var(--sev-${k}-border)`
    };
  }
}
