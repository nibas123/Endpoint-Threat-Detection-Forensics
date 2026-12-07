import { Component, Input, Output, EventEmitter } from '@angular/core';
import { CommonModule } from '@angular/common';
import { TimelineEvent } from '../../../core/models/security.models';
import { SeverityBadgeComponent } from './severity-badge.component';

@Component({
  selector: 'app-timeline-item',
  standalone: true,
  imports: [CommonModule, SeverityBadgeComponent],
  template: `
    <div
      (click)="select.emit(item)"
      class="relative pl-6 pb-5 cursor-pointer group"
      [class.pb-0]="isLast">
      <!-- Connector Rail -->
      <span
        *ngIf="!isLast"
        class="absolute left-[7px] top-3 bottom-0 w-px bg-line">
      </span>

      <!-- Severity Node Dot -->
      <span
        class="absolute left-0.5 top-1.5 w-3 h-3 rounded-full border-2 border-surface transition-transform duration-150 group-hover:scale-110"
        [style.backgroundColor]="dotColor">
      </span>

      <!-- Row Content -->
      <div
        class="p-3 rounded-md border transition-colors duration-150"
        [ngClass]="
          selected
            ? 'bg-accent-soft border-accent-border'
            : 'bg-surface border-line group-hover:bg-surface-hover'
        ">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex flex-wrap items-center gap-2 min-w-0">
            <span class="font-mono text-[11px] font-medium text-accent-text tabular-nums">{{ item.timestamp }}</span>
            <span class="text-xs font-semibold text-ink-primary">{{ item.title }}</span>
            <span *ngIf="item.pid" class="font-mono text-[10.5px] px-1.5 py-0.2 rounded bg-surface-secondary border border-line text-ink-secondary">
              PID {{ item.pid }}
            </span>
            <span *ngIf="item.processName" class="font-mono text-[11px] text-ink-secondary">
              {{ item.processName }}
            </span>
          </div>

          <div class="flex items-center gap-1.5 shrink-0">
            <span
              *ngIf="item.mitreTechnique"
              class="font-mono text-[10.5px] px-1.5 py-0.5 rounded bg-surface-secondary border border-line text-ink-secondary">
              {{ item.mitreTechnique }}
            </span>
            <app-severity-badge [severity]="item.severity"></app-severity-badge>
          </div>
        </div>

        <p class="mt-2 font-mono text-[11.5px] text-ink-secondary bg-surface-inset px-2.5 py-1.5 rounded border border-line-subtle break-all">
          {{ item.description }}
        </p>
      </div>
    </div>
  `
})
export class TimelineItemComponent {
  @Input({ required: true }) item!: TimelineEvent;
  @Input() selected: boolean = false;
  @Input() isLast: boolean = false;
  @Output() select = new EventEmitter<TimelineEvent>();

  get dotColor(): string {
    switch (this.item.severity) {
      case 'Critical':
        return 'var(--sev-critical-dot)';
      case 'High':
        return 'var(--sev-high-dot)';
      case 'Medium':
        return 'var(--sev-medium-dot)';
      case 'Low':
        return 'var(--sev-low-dot)';
      default:
        return 'var(--sev-info-dot)';
    }
  }
}
