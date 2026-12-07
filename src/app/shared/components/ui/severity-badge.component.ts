import { Component, Input } from '@angular/core';
import { CommonModule } from '@angular/common';
import { SeverityLevel } from '../../../core/models/security.models';

@Component({
  selector: 'app-severity-badge',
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
      <span>{{ severity }}</span>
    </span>
  `
})
export class SeverityBadgeComponent {
  @Input({ required: true }) severity: SeverityLevel | string = 'Informational';
  @Input() showDot: boolean = true;

  private get key(): string {
    switch (this.severity) {
      case 'Critical':
        return 'critical';
      case 'High':
        return 'high';
      case 'Medium':
        return 'medium';
      case 'Low':
        return 'low';
      case 'Healthy':
        return 'healthy';
      default:
        return 'info';
    }
  }

  get dotColor(): string {
    return `var(--sev-${this.key}-dot)`;
  }

  get badgeStyle(): Record<string, string> {
    const k = this.key;
    return {
      color: `var(--sev-${k}-text)`,
      backgroundColor: `var(--sev-${k}-bg)`,
      borderColor: `var(--sev-${k}-border)`
    };
  }
}
